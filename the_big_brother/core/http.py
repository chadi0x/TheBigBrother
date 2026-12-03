"""Small, dependency-free HTTP client with a per-hop SSRF guard.

The existing VX.1 engines use ``urllib`` directly. New VX.2 tools should use
this client (through :class:`the_big_brother.core.context.ToolContext`) so that
every request and every redirect is validated by :mod:`core.egress`.
"""
from __future__ import annotations

import gzip
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .egress import EgressBlocked, Resolver, validate_url

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 "
    "BigBrother-VX2/11.0 (+https://thebigbrother.cloud)"
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _decode_body(raw: bytes, headers: Dict[str, str]) -> bytes:
    encoding = (headers.get("content-encoding") or "").lower()
    if encoding == "gzip":
        try:
            return gzip.decompress(raw)
        except Exception:
            return raw
    if encoding == "deflate":
        try:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
        except Exception:
            try:
                return zlib.decompress(raw)
            except Exception:
                return raw
    return raw


@dataclass
class HTTPResponse:
    ok: bool = False
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    text: str = ""
    url: str = ""
    final_url: str = ""
    chain: List[Dict[str, Any]] = field(default_factory=list)
    redirect_count: int = 0
    error: Optional[str] = None
    elapsed_ms: int = 0
    json: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "headers": self.headers,
            "text": self.text,
            "url": self.url,
            "final_url": self.final_url,
            "chain": self.chain,
            "redirect_count": self.redirect_count,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


class HTTPClient:
    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_bytes: int = 262144,
        max_redirects: int = 6,
        user_agent: str = DEFAULT_UA,
        resolver: Optional[Resolver] = None,
        allow_private: bool = False,
        verify_tls: bool = True,
    ) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self.resolver = resolver
        self.allow_private = allow_private
        self.verify_tls = verify_tls

    def _opener(self) -> urllib.request.OpenerDirector:
        handlers: List[Any] = [_NoRedirect()]
        if not self.verify_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=context))
        return urllib.request.build_opener(*handlers)

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Any = None,
        json_body: Any = None,
        timeout: Optional[float] = None,
        allow_redirects: bool = True,
        max_redirects: Optional[int] = None,
        max_bytes: Optional[int] = None,
    ) -> HTTPResponse:
        started = time.perf_counter()
        max_hops = self.max_redirects if max_redirects is None else max_redirects
        current = url
        method = method.upper()
        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            hdrs.update({str(k): str(v) for k, v in headers.items()})
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(data, (dict, list)):
            data = json.dumps(data).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(data, str):
            data = data.encode("utf-8")

        body = b""
        status = 0
        final_headers: Dict[str, str] = {}
        chain: List[Dict[str, Any]] = []
        error: Optional[str] = None
        resp_json: Optional[Any] = None
        opener = self._opener()

        for hop in range(max_hops + 1):
            try:
                validate_url(current, resolver=self.resolver, allow_private=self.allow_private)
            except EgressBlocked as exc:
                error = f"egress blocked: {exc}"
                chain.append({"url": current, "status": 0, "error": error})
                break

            req = urllib.request.Request(current, data=data, method=method, headers=hdrs)
            try:
                raw_resp = opener.open(req, timeout=timeout or self.timeout)
            except urllib.error.HTTPError as exc:
                raw_resp = exc
            except Exception as exc:  # never raise from a recon client
                error = f"{type(exc).__name__}: {exc}"
                chain.append({"url": current, "status": 0, "error": error})
                break

            try:
                status = int(raw_resp.getcode() or 0)
            except Exception:
                status = int(getattr(raw_resp, "status", 0) or 0)
            resp_headers = {}
            try:
                resp_headers = {
                    str(k).lower(): str(v) for k, v in (raw_resp.headers.items() if raw_resp.headers else [])
                }
                set_cookies = raw_resp.headers.get_all("Set-Cookie") or []
                if set_cookies:
                    resp_headers["set-cookie"] = "\n".join(set_cookies)
            except Exception:
                resp_headers = {}
            try:
                raw = b"" if method == "HEAD" else raw_resp.read(max_bytes or self.max_bytes)
            except Exception:
                raw = b""
            body = _decode_body(raw, resp_headers)
            final_headers = resp_headers
            location = resp_headers.get("location", "")
            chain.append(
                {
                    "url": current,
                    "status": status,
                    "server": resp_headers.get("server", ""),
                    "content_type": resp_headers.get("content-type", ""),
                    "location": location,
                    "bytes": len(body),
                }
            )
            if allow_redirects and status in (301, 302, 303, 307, 308) and location and hop < max_hops:
                current = urllib.parse.urljoin(current, location)
                if status == 303 or (status in (301, 302) and method == "POST"):
                    method = "GET"
                    data = None
                    hdrs.pop("Content-Type", None)
                continue
            break

        text = body.decode("utf-8", errors="replace")
        if text:
            stripped = text.lstrip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    resp_json = json.loads(text)
                except Exception:
                    resp_json = None
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return HTTPResponse(
            ok=200 <= status < 400,
            status=status,
            headers=final_headers,
            body=body,
            text=text,
            url=url,
            final_url=current,
            chain=chain,
            redirect_count=max(0, len(chain) - 1),
            error=error,
            elapsed_ms=elapsed_ms,
            json=resp_json,
        )

    def get(self, url: str, **kwargs: Any) -> HTTPResponse:
        return self.request(url, method="GET", **kwargs)

    def post(self, url: str, **kwargs: Any) -> HTTPResponse:
        return self.request(url, method="POST", **kwargs)

    def get_json(self, url: str, **kwargs: Any) -> HTTPResponse:
        kwargs.setdefault("headers", {})
        kwargs["headers"].setdefault("Accept", "application/json")
        return self.request(url, method="GET", **kwargs)

    def get_text(self, url: str, **kwargs: Any) -> HTTPResponse:
        return self.request(url, method="GET", **kwargs)
