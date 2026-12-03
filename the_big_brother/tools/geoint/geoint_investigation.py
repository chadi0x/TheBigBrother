"""Native VX.2 workflow: coordinate investigation.

Combines map/POI context, live flights, satellite overpasses and MGRS
conversion for a latitude/longitude pair. Useful for geolocation triage.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.models import InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _as_float(value: Any) -> float:
    return float(str(value).strip())


class GeointInvestigationTool:
    spec = ToolSpec(
        id="geoint_investigation",
        name="GEOINT Investigation",
        pack="geoint",
        description=(
            "Coordinate triage: map/POI context, live flights, satellite overpasses "
            "and MGRS conversion for a latitude/longitude pair."
        ),
        inputs=[
            InputField(name="lat", label="LATITUDE", placeholder="40.7128", type="number"),
            InputField(name="lon", label="LONGITUDE", placeholder="-74.0060", type="number"),
            InputField(
                name="radius",
                label="FLIGHT RADIUS (KM)",
                placeholder="100",
                type="number",
                required=False,
                default=100,
                hint="Radius for the live flight query.",
            ),
        ],
        mode="passive",
        auth="none",
        risk="low",
        tags=["geoint", "coordinates", "flights", "satellite", "mgrs", "keyless"],
        cache_ttl=300,
        timeout_seconds=120.0,
        sample="40.7128",
        sources=["geoint_spy", "flight_radar", "orbital_eye", "mgrs_tracker"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        lat_raw = params.get("lat", params.get("target"))
        lon_raw = params.get("lon")
        try:
            lat = _as_float(lat_raw)
            lon = _as_float(lon_raw)
        except (TypeError, ValueError):
            return ResultEnvelope(
                tool=self.spec.id,
                target=f"{lat_raw},{lon_raw}",
                status="error",
                summary="Provide a numeric latitude and longitude.",
                risk=make_risk(0),
            )
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return ResultEnvelope(
                tool=self.spec.id,
                target=f"{lat},{lon}",
                status="error",
                summary="Latitude must be -90..90 and longitude -180..180.",
                risk=make_risk(0),
            )
        try:
            radius = float(params.get("radius") or 100)
        except (TypeError, ValueError):
            radius = 100.0
        radius = max(1.0, min(1000.0, radius))

        from ...modules.flight_radar import get_flight_radar
        from ...modules.geoint_spy import get_geoint_data
        from ...modules.mgrs_tracker import calculate_mgrs_tracker_async
        from ...modules.orbital_eye import orbital_eye_recon

        results = await asyncio.gather(
            asyncio.to_thread(get_geoint_data, str(lat), str(lon)),
            asyncio.to_thread(get_flight_radar, lat, lon, radius),
            orbital_eye_recon(lat, lon),
            calculate_mgrs_tracker_async(lat, lon),
            return_exceptions=True,
        )
        names = ("map", "flights", "orbital", "mgrs")
        step_results: Dict[str, Any] = {}
        step_status: Dict[str, str] = {}
        notes: List[str] = []
        successes = 0
        flight_count = 0
        for name, result in zip(names, results):
            if isinstance(result, Exception):
                step_status[name] = "error"
                notes.append(f"{name}: {type(result).__name__}: {result}")
                continue
            step_status[name] = "success"
            step_results[name] = result
            successes += 1
            if name == "flights" and isinstance(result, dict):
                values = result.get("flights") or result.get("aircraft") or []
                flight_count = len(values) if isinstance(values, list) else 0

        status = "success" if successes == len(names) else ("degraded" if successes else "error")
        summary = (
            f"GEOINT investigation for {lat},{lon}: {successes}/{len(names)} sources succeeded"
            + (f", {flight_count} live flight(s) nearby" if flight_count else "")
            + "."
        )
        return ResultEnvelope(
            status=status,
            tool=self.spec.id,
            target=f"{lat},{lon}",
            risk=make_risk(0, confidence=0.7),
            summary=summary,
            data={
                "latitude": lat,
                "longitude": lon,
                "radius_km": radius,
                "steps": step_status,
                "step_results": step_results,
                "flight_count": flight_count,
            },
            notes=notes,
            sources=[{"name": name, "status": step_status.get(name, "error")} for name in names],
        )


_TOOL = GeointInvestigationTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
