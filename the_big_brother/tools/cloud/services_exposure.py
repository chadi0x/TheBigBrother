"""Native VX.2 exposure checks for common self-hosted services.

Read-only probes for Kubernetes, Docker, Elasticsearch, Redis, Jenkins and
Grafana, plus an authorized cloud-metadata proxy check.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ...core.context import ToolContext
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry
from ...core.validate import normalize_url


async def _probe(ctx: ToolContext, base: str, paths: Dict[str, str], timeout: float = 8.0) -> Dict[str, Any]:
    responses = await asyncio.gather(*[asyncio.to_thread(ctx.http.get, urljoin(base, path), timeout=timeout) for path in paths.values()])
    return dict(zip(paths.keys(), responses))


def _statuses(by_key: Dict[str, Any]) -> Dict[str, int]:
    return {key: int(response.status) for key, response in by_key.items()}


def _json(response: Any) -> Any:
    return response.json if response is not None else None


class KubernetesApiExposureTool:
    spec = ToolSpec(
        id="k8s_api_exposure",
        name="Kubernetes API Exposure",
        pack="cloud",
        description="Check a Kubernetes API for version disclosure, anonymous auth and namespace listing.",
        inputs=[InputField(name="target", label="KUBERNETES API URL", placeholder="https://k8s.example.com:6443")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "kubernetes", "exposure", "keyless"],
        cache_ttl=300,
        sample="https://k8s.example.com:6443",
        sources=["Live Kubernetes API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the API URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {"version": "version", "api": "api", "apis": "apis", "healthz": "healthz", "metrics": "metrics", "namespaces": "api/v1/namespaces"}
        by_key = await _probe(ctx, base, probes)
        version_payload = _json(by_key["version"]) if isinstance(_json(by_key["version"]), dict) else {}
        namespaces = _json(by_key["namespaces"])
        namespace_names: List[str] = []
        if isinstance(namespaces, dict) and isinstance(namespaces.get("items"), list):
            namespace_names = [str((item.get("metadata") or {}).get("name", "")) for item in namespaces["items"] if isinstance(item, dict)]
        findings: List[Finding] = []
        score = 0
        if version_payload.get("gitVersion"):
            score += 20
            findings.append(Finding(severity="medium", title="Kubernetes API reachable", detail=f"Version {version_payload.get('gitVersion')} ({version_payload.get('platform', '')}).", recommendation="Restrict API access to trusted networks and require strong auth.", tags=["kubernetes", "api"], confidence=0.9))
        if namespace_names:
            score += 55
            findings.append(Finding(severity="high", title="Anonymous namespace listing", detail=", ".join(namespace_names[:20]), recommendation="Disable anonymous auth and review RBAC bindings.", tags=["kubernetes", "auth"], confidence=0.9))
        if by_key["metrics"].status == 200:
            score += 15
            findings.append(Finding(severity="medium", title="Metrics endpoint exposed", detail="/metrics returned 200.", recommendation="Restrict metrics to the monitoring network.", tags=["kubernetes", "metrics"], confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No Kubernetes API exposure detected", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Kubernetes API {target}: version={version_payload.get('gitVersion', 'n/a')}, namespaces={len(namespace_names)}, risk {min(100, score)}/100.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "version": version_payload, "namespaces": namespace_names},
            sources=[{"name": "Live Kubernetes API", "url": target, "status": "ok"}],
        ).sort_findings()


class DockerApiExposureTool:
    spec = ToolSpec(
        id="docker_api_exposure",
        name="Docker API Exposure",
        pack="cloud",
        description="Detect an unauthenticated Docker Engine API via version, info and container listing.",
        inputs=[InputField(name="target", label="DOCKER API URL", placeholder="http://host:2375")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "docker", "exposure", "keyless"],
        cache_ttl=300,
        sample="http://host:2375",
        sources=["Live Docker API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the Docker API URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {"version": "version", "info": "info", "containers": "containers/json", "ping": "_ping"}
        by_key = await _probe(ctx, base, probes)
        version_payload = _json(by_key["version"]) if isinstance(_json(by_key["version"]), dict) else {}
        containers = _json(by_key["containers"])
        names = []
        if isinstance(containers, list):
            names = [str(item.get("Names", [""])[0] if item.get("Names") else item.get("Id", "")[:12]) for item in containers if isinstance(item, dict)]
        findings: List[Finding] = []
        score = 0
        if version_payload.get("ApiVersion") or by_key["ping"].text.strip() == "OK":
            score += 45
            findings.append(Finding(severity="high", title="Docker API reachable", detail=f"API {version_payload.get('ApiVersion', 'unknown')} on {version_payload.get('Os', '')}/{version_payload.get('Arch', '')}.", recommendation="Never expose the Docker socket; require TLS client auth or a local proxy.", tags=["docker", "api"], confidence=0.9))
        if names:
            score += 45
            findings.append(Finding(severity="critical", title="Container listing exposed", detail=", ".join(names[:20]), recommendation="Treat the host as compromised-adjacent and lock down the API immediately.", tags=["docker", "exposure"], confidence=0.95))
        if not findings:
            findings.append(Finding(severity="info", title="No Docker API exposure detected", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.9),
            summary=f"Docker API {target}: reachable={'yes' if score else 'no'}, containers={len(names)}.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "version": version_payload, "containers": names[:50]},
            sources=[{"name": "Live Docker API", "url": target, "status": "ok"}],
        ).sort_findings()


class ElasticsearchExposureTool:
    spec = ToolSpec(
        id="elasticsearch_exposure",
        name="Elasticsearch Exposure",
        pack="cloud",
        description="Check for an unauthenticated Elasticsearch cluster, index names and document counts.",
        inputs=[InputField(name="target", label="ELASTICSEARCH URL", placeholder="http://host:9200")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "elasticsearch", "exposure", "keyless"],
        cache_ttl=300,
        sample="http://host:9200",
        sources=["Live Elasticsearch API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the Elasticsearch URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {"root": "", "health": "_cluster/health", "indices": "_cat/indices?format=json"}
        by_key = await _probe(ctx, base, probes)
        root = _json(by_key["root"]) if isinstance(_json(by_key["root"]), dict) else {}
        health = _json(by_key["health"]) if isinstance(_json(by_key["health"]), dict) else {}
        indices = _json(by_key["indices"]) if isinstance(_json(by_key["indices"]), list) else []
        index_names = [str(item.get("index", "")) for item in indices if isinstance(item, dict)]
        findings: List[Finding] = []
        score = 0
        if root.get("version", {}).get("number"):
            score += 30
            findings.append(Finding(severity="high", title="Elasticsearch cluster reachable", detail=f"Version {root['version']['number']}; cluster {root.get('cluster_name', '')}.", recommendation="Require authentication and restrict network access.", tags=["elasticsearch", "exposure"], confidence=0.9))
        if index_names:
            score += 35
            findings.append(Finding(severity="high", title="Index metadata exposed", detail=", ".join(index_names[:25]), recommendation="Treat index names and counts as sensitive; lock down the cluster.", tags=["elasticsearch", "data"], confidence=0.9))
        if health.get("status"):
            findings.append(Finding(severity="info", title="Cluster health disclosed", detail=f"Status {health.get('status')}, nodes {health.get('number_of_nodes', '?')}.", confidence=0.8))
        if not findings:
            findings.append(Finding(severity="info", title="No Elasticsearch exposure detected", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.9),
            summary=f"Elasticsearch {target}: version={root.get('version', {}).get('number', 'n/a')}, indices={len(index_names)}.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "version": root.get("version", {}), "cluster_name": root.get("cluster_name", ""), "health": health, "indices": index_names[:100]},
            sources=[{"name": "Live Elasticsearch API", "url": target, "status": "ok"}],
        ).sort_findings()


class RedisExposureTool:
    spec = ToolSpec(
        id="redis_exposure",
        name="Redis Exposure",
        pack="cloud",
        description="Check for an unauthenticated Redis instance with PING and INFO. Read-only; no writes.",
        inputs=[InputField(name="target", label="REDIS HOST:PORT", placeholder="host:6379")],
        mode="active",
        auth="none",
        risk="low",
        tags=["cloud", "redis", "exposure", "authorized"],
        cache_ttl=120,
        requires_authorization=True,
        sample="host:6379",
        sources=["Direct Redis protocol"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        raw = str(params.get("target") or "").strip()
        host, _, port_text = raw.partition(":")
        port = int(port_text) if port_text.isdigit() else 6379
        if not host:
            return ResultEnvelope(tool=self.spec.id, target=raw, status="error", summary="Enter host:port.", risk=make_risk(0))
        banner = ""
        info = ""
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
            writer.write(b"PING\r\n")
            await writer.drain()
            banner = (await asyncio.wait_for(reader.read(256), timeout=2.0)).decode("latin-1", errors="replace")
            if "PONG" in banner:
                writer.write(b"INFO\r\n")
                await writer.drain()
                info = (await asyncio.wait_for(reader.read(8192), timeout=2.0)).decode("latin-1", errors="replace")
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        except Exception as exc:
            return ResultEnvelope(tool=self.spec.id, target=raw, status="degraded", summary=f"Redis check failed: {type(exc).__name__}: {exc}", risk=make_risk(0))
        unauth = "PONG" in banner
        version = ""
        match = re.search(r"redis_version:([^\r\n]+)", info)
        if match:
            version = match.group(1).strip()
        findings: List[Finding] = []
        if unauth:
            findings.append(Finding(severity="critical", title="Unauthenticated Redis", detail=f"PING returned PONG; version {version or 'unknown'}.", recommendation="Bind Redis to localhost, require a password/ACL and never expose it to the internet.", tags=["redis", "exposure"], confidence=0.95))
        else:
            findings.append(Finding(severity="info", title="Redis did not answer PING", detail=banner[:120] or "No banner.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=raw,
            risk=make_risk(85 if unauth else 0, confidence=0.9),
            summary=f"Redis {raw}: unauthenticated={'yes' if unauth else 'no'}, version={version or 'unknown'}.",
            findings=findings,
            data={"host": host, "port": port, "unauthenticated": unauth, "banner": banner[:200], "version": version, "info_sample": info[:2000]},
            sources=[{"name": "Direct Redis protocol", "url": f"redis://{host}:{port}", "status": "ok" if unauth or banner else "degraded"}],
        ).sort_findings()


class JenkinsExposureTool:
    spec = ToolSpec(
        id="jenkins_exposure",
        name="Jenkins Exposure",
        pack="cloud",
        description="Check Jenkins for anonymous read, job listing, manage pages and the script console.",
        inputs=[InputField(name="target", label="JENKINS URL", placeholder="https://jenkins.example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "jenkins", "cicd", "exposure", "keyless"],
        cache_ttl=300,
        sample="https://jenkins.example.com",
        sources=["Live Jenkins UI"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the Jenkins URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {"api": "api/json", "script": "script", "manage": "manage", "login": "login"}
        by_key = await _probe(ctx, base, probes)
        api = _json(by_key["api"]) if isinstance(_json(by_key["api"]), dict) else {}
        jobs = [str(item.get("name", "")) for item in api.get("jobs", []) or [] if isinstance(item, dict)]
        script_text = by_key["script"].text.lower()
        script_console = by_key["script"].status == 200 and ("groovy" in script_text or "script console" in script_text)
        findings: List[Finding] = []
        score = 0
        if jobs:
            score += 40
            findings.append(Finding(severity="high", title="Jenkins jobs exposed anonymously", detail=", ".join(jobs[:25]), recommendation="Require authentication and restrict anonymous read.", tags=["jenkins", "cicd"], confidence=0.9))
        if script_console:
            score += 60
            findings.append(Finding(severity="critical", title="Jenkins script console reachable", detail="/script appears accessible.", recommendation="Disable the script console or require admin auth immediately.", tags=["jenkins", "rce"], confidence=0.85))
        if by_key["manage"].status == 200:
            score += 15
            findings.append(Finding(severity="medium", title="Jenkins manage page reachable", detail="/manage returned 200.", recommendation="Restrict administrative pages by role.", tags=["jenkins"], confidence=0.75))
        if not findings:
            findings.append(Finding(severity="info", title="No Jenkins exposure detected", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Jenkins {target}: jobs={len(jobs)}, script_console={'yes' if script_console else 'no'}, risk {min(100, score)}/100.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "jobs": jobs[:100], "script_console": script_console},
            sources=[{"name": "Live Jenkins UI", "url": target, "status": "ok"}],
        ).sort_findings()


class GrafanaExposureTool:
    spec = ToolSpec(
        id="grafana_exposure",
        name="Grafana Exposure",
        pack="cloud",
        description="Check Grafana health, version and anonymous dashboard search.",
        inputs=[InputField(name="target", label="GRAFANA URL", placeholder="https://grafana.example.com")],
        mode="passive",
        auth="none",
        risk="low",
        tags=["cloud", "grafana", "exposure", "keyless"],
        cache_ttl=300,
        sample="https://grafana.example.com",
        sources=["Live Grafana API"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = normalize_url(str(params.get("target") or ""))
        if not urlsplit(target).hostname:
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the Grafana URL.", risk=make_risk(0))
        base = target.rstrip("/") + "/"
        probes = {"health": "api/health", "search": "api/search?type=dash-db", "login": "login"}
        by_key = await _probe(ctx, base, probes)
        health = _json(by_key["health"]) if isinstance(_json(by_key["health"]), dict) else {}
        dashboards = _json(by_key["search"]) if isinstance(_json(by_key["search"]), list) else []
        titles = [str(item.get("title", "")) for item in dashboards if isinstance(item, dict)]
        findings: List[Finding] = []
        score = 0
        if health.get("version"):
            score += 10
            findings.append(Finding(severity="low", title="Grafana version disclosed", detail=f"Version {health['version']}; database {health.get('database', '?')}.", recommendation="Suppress version details and keep Grafana patched.", tags=["grafana", "disclosure"], confidence=0.85))
        if titles:
            score += 45
            findings.append(Finding(severity="high", title="Grafana dashboards exposed anonymously", detail=", ".join(titles[:25]), recommendation="Disable anonymous access or restrict it to a public org.", tags=["grafana", "data"], confidence=0.9))
        if not findings:
            findings.append(Finding(severity="info", title="No Grafana exposure detected", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(min(100, score), confidence=0.85),
            summary=f"Grafana {target}: version={health.get('version', 'n/a')}, dashboards={len(titles)}.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "health": health, "dashboards": titles[:100]},
            sources=[{"name": "Live Grafana API", "url": target, "status": "ok"}],
        ).sort_findings()


class CloudMetadataProbeTool:
    spec = ToolSpec(
        id="cloud_metadata_probe",
        name="Cloud Metadata Probe",
        pack="cloud",
        description="Authorized check of an approved proxy for AWS/GCP/Azure instance metadata exposure.",
        inputs=[InputField(name="target", label="AUTHORIZED PROXY URL", placeholder="http://127.0.0.1:8080/metadata", hint="Point at a proxy you control that forwards to the metadata service.")],
        mode="active",
        auth="none",
        risk="medium",
        tags=["cloud", "metadata", "ssrf", "authorized"],
        cache_ttl=0,
        requires_authorization=True,
        sample="http://127.0.0.1:8080/metadata",
        sources=["Authorized metadata proxy"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        target = str(params.get("target") or "").strip()
        if not target.startswith("http"):
            return ResultEnvelope(tool=self.spec.id, target=target, status="error", summary="Enter the authorized proxy URL.", risk=make_risk(0))
        base = target if target.endswith("/") else target + "/"
        probes = {
            "aws": "latest/meta-data/",
            "gcp": "computeMetadata/v1/",
            "azure": "metadata/instance?api-version=2021-02-01",
        }
        by_key = await _probe(ctx, base, probes)
        hits: List[Dict[str, Any]] = []
        for provider, response in by_key.items():
            text = response.text or ""
            markers = {
                "aws": ("ami-id", "instance-id", "iam/", "placement/"),
                "gcp": ("project/project-id", "instance/", "service-accounts/"),
                "azure": ("compute", "vmId", "subscriptionId"),
            }[provider]
            if response.status == 200 and any(marker in text for marker in markers):
                hits.append({"provider": provider, "url": urljoin(base, probes[provider]), "sample": text[:400]})
        findings: List[Finding] = []
        if hits:
            findings.append(
                Finding(
                    severity="critical",
                    title="Cloud instance metadata is reachable",
                    detail=", ".join(item["provider"] for item in hits),
                    recommendation="Fix the SSRF path, require IMDSv2, and block metadata egress from application workloads.",
                    tags=["cloud", "metadata", "ssrf"],
                    confidence=0.95,
                )
            )
        else:
            findings.append(Finding(severity="info", title="No metadata response through the proxy", detail=f"Probes: {_statuses(by_key)}", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=target,
            risk=make_risk(95 if hits else 0, confidence=0.9),
            summary=f"Cloud metadata probe via {target}: {len(hits)} provider(s) reachable.",
            findings=findings,
            data={"target": target, "probes": _statuses(by_key), "hits": hits},
            sources=[{"name": "Authorized metadata proxy", "url": target, "status": "ok"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (
        KubernetesApiExposureTool(),
        DockerApiExposureTool(),
        ElasticsearchExposureTool(),
        RedisExposureTool(),
        JenkinsExposureTool(),
        GrafanaExposureTool(),
        CloudMetadataProbeTool(),
    ):
        registry.register(tool, replace=True)
