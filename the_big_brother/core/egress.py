"""Egress guard / SSRF protection.

Any tool that fetches a user-supplied URL must call :func:`validate_url` first
(or use :class:`the_big_brother.core.http.HTTPClient`, which does it on every
hop). The guard blocks loopback, private, link-local, multicast, reserved and
cloud-metadata destinations, plus non-HTTP schemes.

DNS rebinding is mitigated by resolving the hostname before the request and
checking every address. A production deployment should additionally pin the
resolved IP for the actual connection; the HTTP client in this package does
that for the redirect chain it controls.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

Resolver = Callable[[str, int], Iterable[Tuple]]


class EgressBlocked(ValueError):
    """Raised when a URL points at a destination the guard refuses to reach."""


BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # carrier-grade NAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local + cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}


def _default_resolver(host: str, port: int) -> List[Tuple]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _iter_addresses(infos: Iterable[Tuple]) -> Iterable[str]:
    for info in infos:
        try:
            sockaddr = info[4]
            yield str(sockaddr[0])
        except (IndexError, TypeError):
            continue


def _normalise_ip(value: str) -> ipaddress._BaseAddress:
    # IPv6 link-local addresses may carry a zone identifier (fe80::1%en0).
    return ipaddress.ip_address(str(value).split("%", 1)[0])


def is_blocked_ip(value: str) -> bool:
    try:
        ip = _normalise_ip(value)
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in network for network in BLOCKED_NETWORKS)


def _is_ip_literal(host: str) -> bool:
    try:
        _normalise_ip(host)
        return True
    except ValueError:
        return False


def validate_url(
    url: str,
    *,
    resolver: Optional[Resolver] = None,
    allow_private: bool = False,
) -> str:
    """Validate a URL and return its hostname.

    Raises :class:`EgressBlocked` for unsafe schemes, missing hosts, embedded
    credentials, blocked hostnames, or any resolved private/reserved address.
    """
    if not isinstance(url, str) or not url.strip():
        raise EgressBlocked("empty URL")
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise EgressBlocked("only http and https are allowed")
    if parsed.username or parsed.password:
        raise EgressBlocked("URLs with embedded credentials are not allowed")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise EgressBlocked("URL has no hostname")
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        if not allow_private:
            raise EgressBlocked(f"blocked hostname: {host}")
    if allow_private:
        return host

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if _is_ip_literal(host):
        if is_blocked_ip(host):
            raise EgressBlocked(f"blocked IP address: {host}")
        return host

    resolve = resolver or _default_resolver
    try:
        infos = list(resolve(host, port))
    except OSError as exc:
        raise EgressBlocked(f"could not resolve {host}: {exc}") from exc
    if not infos:
        raise EgressBlocked(f"could not resolve {host}")
    for address in _iter_addresses(infos):
        if is_blocked_ip(address):
            raise EgressBlocked(f"{host} resolves to a blocked address: {address}")
    return host


def is_safe_url(url: str, *, resolver: Optional[Resolver] = None, allow_private: bool = False) -> bool:
    try:
        validate_url(url, resolver=resolver, allow_private=allow_private)
        return True
    except EgressBlocked:
        return False
