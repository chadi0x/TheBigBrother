"""Native VX.2 network tools: TLS posture, port scan and service fingerprint.

The active tools require an explicit authorization flag in the registry.
"""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

DEFAULT_PORTS = "21,22,23,25,53,80,110,143,443,445,465,587,993,995,1433,1521,3306,3389,5432,6379,8080,8443,9200,27017"


def _split_host_port(value: str, default_port: int = 443) -> Tuple[str, int]:
    raw = (value or "").strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        return parsed.hostname or "", parsed.port or default_port
    if raw.count(":") == 1 and raw.rsplit(":", 1)[-1].isdigit():
        host, port = raw.rsplit(":", 1)
        return host, int(port)
    return raw, default_port


def _decode_certificate(der: bytes) -> Dict[str, Any]:
    if not der:
        return {}
    path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
            path = handle.name
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if path:
            try:
                import os

                os.unlink(path)
            except OSError:
                pass


def _inspect_tls(host: str, port: int, timeout: float = 8.0) -> Dict[str, Any]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True) or b""
            cert = _decode_certificate(der)
            return {
                "version": tls.version() or "",
                "cipher": (tls.cipher() or ("", "", 0))[0],
                "cert": cert,
                "der": der,
            }


def _cert_names(cert: Dict[str, Any]) -> List[str]:
    names = []
    for item in cert.get("subjectAltName", []) or []:
        if isinstance(item, tuple) and len(item) == 2:
            names.append(str(item[1]))
    return names


def _expiry(cert: Dict[str, Any]) -> Optional[datetime]:
    value = cert.get("notAfter")
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class TlsAuditTool:
    spec = ToolSpec(
        id="tls_audit",
        name="TLS Posture Audit",
        pack="network",
        description="Inspect TLS version, cipher, certificate subject/issuer, SANs and expiry.",
        inputs=[InputField(name="target", label="HOST:PORT", placeholder="example.com:443")],
        mode="active",
        auth="none",
        risk="low",
        tags=["network", "tls", "certificate", "posture"],
        cache_ttl=300,
        requires_authorization=True,
        sample="example.com:443",
        sources=["Direct TLS handshake"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        host, port = _split_host_port(str(params.get("target") or ""))
        if not host:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Enter a host and port.", risk=make_risk(0))
        try:
            info = await asyncio.to_thread(_inspect_tls, host, port, 8.0)
        except Exception as exc:
            return ResultEnvelope(
                tool=self.spec.id,
                target=f"{host}:{port}",
                status="degraded",
                summary=f"TLS handshake failed: {type(exc).__name__}: {exc}",
                risk=make_risk(0),
            )
        cert = info.get("cert") or {}
        version = str(info.get("version") or "")
        expiry = _expiry(cert)
        days = int((expiry - datetime.now(timezone.utc)).total_seconds() / 86400) if expiry else None
        subject = ", ".join("=".join(item) for part in cert.get("subject", []) or [] for item in part)
        issuer = ", ".join("=".join(item) for part in cert.get("issuer", []) or [] for item in part)
        names = _cert_names(cert)
        findings: List[Finding] = []
        score = 0
        if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            score += 45
            findings.append(Finding(severity="high", title=f"Legacy TLS version: {version}", detail="The endpoint negotiated an obsolete protocol.", recommendation="Disable TLS 1.0/1.1 and require TLS 1.2+.", tags=["tls", "protocol"], confidence=0.9))
        if days is not None and days < 0:
            score += 55
            findings.append(Finding(severity="high", title="Certificate expired", detail=f"notAfter={cert.get('notAfter', '')}", recommendation="Renew the certificate.", tags=["tls", "certificate"], confidence=0.95))
        elif days is not None and days < 30:
            score += 25
            findings.append(Finding(severity="medium", title="Certificate expires soon", detail=f"{days} day(s) remaining.", recommendation="Renew before expiry.", tags=["tls", "certificate"], confidence=0.9))
        if subject and issuer and subject == issuer:
            score += 20
            findings.append(Finding(severity="medium", title="Self-signed certificate", detail=issuer[:200], recommendation="Use a publicly trusted or properly pinned CA.", tags=["tls", "certificate"], confidence=0.85))
        if not findings:
            findings.append(Finding(severity="info", title="TLS endpoint looks healthy", detail=f"{version}, expires in {days if days is not None else '?'} day(s).", confidence=0.8))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{host}:{port}",
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"TLS audit {host}:{port}: {version or 'unknown'}, cipher {info.get('cipher', '')}, expires in {days if days is not None else '?'} day(s).",
            findings=findings,
            data={
                "host": host,
                "port": port,
                "version": version,
                "cipher": info.get("cipher", ""),
                "subject": subject,
                "issuer": issuer,
                "san": names[:50],
                "not_after": cert.get("notAfter", ""),
                "days_remaining": days,
                "serial": cert.get("serialNumber", ""),
            },
            sources=[{"name": "Direct TLS handshake", "url": f"tls://{host}:{port}", "status": "ok"}],
        ).sort_findings()


class PortScanTool:
    spec = ToolSpec(
        id="port_scan",
        name="Port & Service Scan",
        pack="network",
        description="TCP connect scan over a bounded port list with lightweight banner capture.",
        inputs=[
            InputField(name="target", label="HOST / IP", placeholder="example.com"),
            InputField(name="ports", label="PORTS", placeholder=DEFAULT_PORTS, required=False, default=DEFAULT_PORTS, hint="Comma-separated; bounded to 200 ports."),
        ],
        mode="active",
        auth="none",
        risk="medium",
        tags=["network", "port-scan", "active", "authorized"],
        cache_ttl=120,
        requires_authorization=True,
        sample="example.com",
        sources=["Direct TCP connect"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        host = str(params.get("target") or "").strip()
        host = re.sub(r"^https?://", "", host).split("/")[0]
        raw_ports = str(params.get("ports") or DEFAULT_PORTS)
        ports: List[int] = []
        for chunk in re.split(r"[,\s]+", raw_ports):
            if not chunk:
                continue
            if "-" in chunk:
                start, _, end = chunk.partition("-")
                if start.isdigit() and end.isdigit() and int(end) >= int(start):
                    ports.extend(range(int(start), min(int(end), int(start) + 64) + 1))
            elif chunk.isdigit():
                ports.append(int(chunk))
        ports = sorted({port for port in ports if 0 < port < 65536})[:200]
        if not host or not ports:
            return ResultEnvelope(tool=self.spec.id, target=host, status="error", summary="Enter a host and at least one valid port.", risk=make_risk(0))

        async def probe(port: int) -> Optional[Dict[str, Any]]:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.5)
                banner = ""
                try:
                    data = await asyncio.wait_for(reader.read(128), timeout=0.8)
                    banner = data.decode("latin-1", errors="replace").strip()
                except Exception:
                    pass
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return {"port": port, "banner": banner[:160]}
            except Exception:
                return None

        results = await asyncio.gather(*[probe(port) for port in ports])
        open_ports = [item for item in results if item]
        findings: List[Finding] = []
        risky = [item for item in open_ports if item["port"] in (21, 23, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017)]
        if risky:
            findings.append(
                Finding(
                    severity="high",
                    title="Sensitive services reachable",
                    detail=", ".join(f"{item['port']} {item['banner'][:40]}".strip() for item in risky),
                    recommendation="Restrict these ports to trusted networks and require authentication.",
                    tags=["network", "exposure"],
                    confidence=0.85,
                )
            )
        if open_ports:
            findings.append(Finding(severity="info", title="Open TCP ports", detail=", ".join(str(item["port"]) for item in open_ports[:50]), confidence=0.9))
        else:
            findings.append(Finding(severity="info", title="No open ports in the tested set", detail=f"{len(ports)} port(s) probed.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=host,
            risk=make_risk(55 if risky else 15 if open_ports else 0, confidence=0.85),
            summary=f"Port scan {host}: {len(open_ports)} open of {len(ports)} probed; {len(risky)} sensitive service(s).",
            findings=findings,
            data={"host": host, "ports_tested": ports, "open_ports": open_ports},
            sources=[{"name": "Direct TCP connect", "url": f"tcp://{host}", "status": "ok"}],
        ).sort_findings()


class ServiceFingerprintTool:
    spec = ToolSpec(
        id="service_fingerprint",
        name="Service Fingerprint",
        pack="network",
        description="Fingerprint an HTTP service from status, headers, title, cookies, security headers and timing.",
        inputs=[InputField(name="target", label="URL", placeholder="https://example.com")],
        mode="active",
        auth="none",
        risk="low",
        tags=["network", "service", "http", "fingerprint"],
        cache_ttl=300,
        requires_authorization=True,
        sample="https://example.com",
        sources=["Live HTTP response"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target.startswith("http"):
            target = "https://" + target
        response = await asyncio.to_thread(ctx.http.get, target, timeout=15.0)
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        title_match = re.search(r"<title[^>]*>([^<]{0,200})</title>", response.text, re.I)
        title = title_match.group(1).strip() if title_match else ""
        findings: List[Finding] = []
        score = 0
        if response.status >= 500:
            score += 20
            findings.append(Finding(severity="medium", title="Server error", detail=f"HTTP {response.status}", confidence=0.8))
        if not headers.get("strict-transport-security") and target.startswith("https"):
            score += 10
            findings.append(Finding(severity="low", title="HSTS not set", detail="Strict-Transport-Security header is missing.", recommendation="Send HSTS with a suitable max-age.", tags=["http", "headers"], confidence=0.8))
        if not headers.get("content-security-policy"):
            score += 8
            findings.append(Finding(severity="low", title="CSP not set", detail="Content-Security-Policy header is missing.", confidence=0.75))
        if headers.get("server"):
            findings.append(Finding(severity="info", title="Server banner", detail=headers["server"][:160], confidence=0.8))
        if headers.get("x-powered-by"):
            findings.append(Finding(severity="info", title="Application banner", detail=headers["x-powered-by"][:160], confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="Service fingerprinted", detail=f"HTTP {response.status}", confidence=0.8))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Service fingerprint {target}: HTTP {response.status}, title '{title[:80]}', {response.elapsed_ms}ms.",
            findings=findings,
            data={
                "status": response.status,
                "title": title,
                "server": headers.get("server", ""),
                "powered_by": headers.get("x-powered-by", ""),
                "content_type": headers.get("content-type", ""),
                "security_headers": {key: headers.get(key, "") for key in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy")},
                "elapsed_ms": response.elapsed_ms,
                "final_url": response.final_url,
            },
            sources=[{"name": "Live HTTP response", "url": target, "status": "ok" if response.status else "degraded"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (TlsAuditTool(), PortScanTool(), ServiceFingerprintTool()):
        registry.register(tool, replace=True)
