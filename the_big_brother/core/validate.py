"""Small, dependency-free input validators shared by tools."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def normalize_domain(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or text
    else:
        text = text.split("/")[0].split("?")[0]
    text = text.strip().strip(".").split(":")[0]
    if text.startswith("www."):
        text = text[4:]
    return text


def is_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value or ""))


def normalize_url(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if not re.match(r"^[a-z][a-z0-9+.-]*://", text, re.I):
        text = "https://" + text
    return text
