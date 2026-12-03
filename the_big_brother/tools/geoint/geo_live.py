"""Native VX.2 GEOINT: Overpass POI discovery and live flight radar."""
from __future__ import annotations

import asyncio
import math
import re
from typing import Any, Dict, List
from urllib.parse import quote

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _coords(value: str) -> tuple:
    numbers = re.findall(r"-?\d+(?:\.\d+)?", value or "")
    if len(numbers) < 2:
        return 0.0, 0.0
    return float(numbers[0]), float(numbers[1])


def _bbox(lat: float, lon: float, radius_km: float) -> tuple:
    lat_delta = radius_km / 111.0
    lon_delta = radius_km / max(1.0, 111.0 * math.cos(math.radians(lat)))
    return lat - lat_delta, lon - lon_delta, lat + lat_delta, lon + lon_delta


class OverpassPoiTool:
    spec = ToolSpec(
        id="overpass_poi",
        name="Overpass POI",
        pack="geoint",
        description="Find nearby amenities, businesses and infrastructure around a coordinate via OpenStreetMap Overpass.",
        inputs=[
            InputField(name="target", label="LAT,LON", placeholder="48.8584,2.2945"),
            InputField(name="radius", label="RADIUS (m)", placeholder="500", required=False, default="500"),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["geoint", "osm", "poi", "overpass", "keyless"],
        cache_ttl=600,
        sample="48.8584,2.2945",
        sources=["OpenStreetMap Overpass"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        lat, lon = _coords(str(params.get("target") or ""))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter lat,lon coordinates.", risk=make_risk(0))
        radius = str(params.get("radius") or "500")
        radius = int(radius) if radius.isdigit() else 500
        radius = max(50, min(radius, 5000))
        query = (
            f"[out:json][timeout:25];("
            f"node(around:{radius},{lat},{lon})[amenity];"
            f"node(around:{radius},{lat},{lon})[shop];"
            f"node(around:{radius},{lat},{lon})[tourism];"
            f"way(around:{radius},{lat},{lon})[building];"
            f");out center tags 120;"
        )
        url = f"https://overpass-api.de/api/interpreter?data={quote(query)}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=35.0)
        payload = response.json if isinstance(response.json, dict) else {}
        elements = [item for item in payload.get("elements", []) or [] if isinstance(item, dict)]
        places: List[Dict[str, Any]] = []
        categories: Dict[str, int] = {}
        for element in elements:
            tags = element.get("tags") if isinstance(element.get("tags"), dict) else {}
            name = tags.get("name") or tags.get("operator") or ""
            category = tags.get("amenity") or tags.get("shop") or tags.get("tourism") or ("building" if tags.get("building") else "other")
            categories[category] = categories.get(category, 0) + 1
            center = element.get("center") if isinstance(element.get("center"), dict) else {}
            places.append(
                {
                    "name": name,
                    "category": category,
                    "lat": element.get("lat") or center.get("lat"),
                    "lon": element.get("lon") or center.get("lon"),
                    "tags": {key: tags[key] for key in ("amenity", "shop", "tourism", "cuisine", "operator", "website") if key in tags},
                }
            )
        findings: List[Finding] = []
        if places:
            findings.append(Finding(severity="info", title="Nearby points of interest", detail=", ".join(f"{key} ({value})" for key, value in sorted(categories.items(), key=lambda item: item[1], reverse=True)[:10]), confidence=0.8))
        else:
            findings.append(Finding(severity="info", title="No POIs returned", detail=f"HTTP {response.status}.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{lat},{lon}",
            risk=make_risk(0, confidence=0.7),
            summary=f"Overpass POI around {lat},{lon} within {radius}m: {len(places)} feature(s), {len(categories)} categories.",
            findings=findings,
            data={"lat": lat, "lon": lon, "radius_m": radius, "count": len(places), "categories": categories, "places": places[:120]},
            sources=[{"name": "OpenStreetMap Overpass", "url": "https://overpass-api.de", "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


class FlightRadarTool:
    spec = ToolSpec(
        id="flight_radar",
        name="Flight Radar",
        pack="geoint",
        description="Live aircraft positions and metadata inside a bounding box via the OpenSky Network.",
        inputs=[
            InputField(name="target", label="LAT,LON", placeholder="51.4700,-0.4543"),
            InputField(name="radius", label="RADIUS (km)", placeholder="75", required=False, default="75"),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["geoint", "flights", "adsb", "opensky", "keyless"],
        cache_ttl=60,
        sample="51.4700,-0.4543",
        sources=["OpenSky Network"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        lat, lon = _coords(str(params.get("target") or ""))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter lat,lon coordinates.", risk=make_risk(0))
        radius = str(params.get("radius") or "75")
        radius = float(radius) if re.match(r"^\d+(\.\d+)?$", radius) else 75.0
        radius = max(5.0, min(radius, 250.0))
        lamin, lomin, lamax, lomax = _bbox(lat, lon, radius)
        url = f"https://opensky-network.org/api/states/all?lamin={lamin:.4f}&lomin={lomin:.4f}&lamax={lamax:.4f}&lomax={lomax:.4f}"
        response = await asyncio.to_thread(ctx.http.get, url, timeout=30.0)
        payload = response.json if isinstance(response.json, dict) else {}
        states = [item for item in payload.get("states", []) or [] if isinstance(item, list) and len(item) >= 11]
        flights: List[Dict[str, Any]] = []
        countries: Dict[str, int] = {}
        for state in states:
            country = str(state[2] or "unknown")
            countries[country] = countries.get(country, 0) + 1
            flights.append(
                {
                    "icao24": state[0],
                    "callsign": str(state[1] or "").strip(),
                    "country": country,
                    "lon": state[5],
                    "lat": state[6],
                    "altitude_m": state[7],
                    "on_ground": bool(state[8]),
                    "velocity_ms": state[9],
                    "heading": state[10],
                }
            )
        findings: List[Finding] = []
        if flights:
            findings.append(Finding(severity="info", title="Aircraft in the area", detail=f"{len(flights)} aircraft from {len(countries)} countries; {sum(1 for item in flights if not item['on_ground'])} airborne.", confidence=0.8))
        else:
            findings.append(Finding(severity="info", title="No aircraft returned", detail=f"HTTP {response.status}; the OpenSky anonymous quota may be exhausted.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{lat},{lon} r={radius:.0f}km",
            risk=make_risk(0, confidence=0.7),
            summary=f"Flight radar around {lat},{lon}: {len(flights)} aircraft in a {radius:.0f}km box.",
            findings=findings,
            data={"center": {"lat": lat, "lon": lon}, "radius_km": radius, "count": len(flights), "countries": countries, "flights": flights[:100], "time": payload.get("time")},
            sources=[{"name": "OpenSky Network", "url": url, "status": "ok" if response.status == 200 else "degraded"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (OverpassPoiTool(), FlightRadarTool()):
        registry.register(tool, replace=True)
