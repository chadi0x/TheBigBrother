"""Shared helpers for file-based tools.

Tools receive files as base64 strings (CLI `--file`, console file picker, API
JSON, MCP arguments). This module decodes them safely and provides hashes,
entropy, type detection and printable-string extraction.
"""
from __future__ import annotations

import base64
import hashlib
import math
import re
from typing import Any, Dict, List


def decode_file_input(value: Any, filename: str = "") -> bytes:
    text = str(value or "").strip()
    if not text:
        return b""
    if text.startswith("data:") and "," in text:
        text = text.split(",", 1)[1]
    compact = "".join(text.split())
    try:
        return base64.b64decode(compact, validate=True)
    except Exception:
        return text.encode("utf-8", errors="replace")


def hashes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: Dict[int, int] = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    length = len(data)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 3)


def detect_type(data: bytes) -> Dict[str, Any]:
    """Return a coarse type, magic and confidence based on file signatures."""
    if not data:
        return {"type": "Empty", "magic": "", "category": "empty"}
    if data.startswith(b"\x7fELF"):
        return {"type": "ELF", "magic": "7f454c46", "category": "executable"}
    if data.startswith(b"MZ"):
        # PE has an e_lfanew pointer at 0x3c.
        if len(data) > 0x40:
            offset = int.from_bytes(data[0x3C:0x40], "little")
            if 0 <= offset < len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00":
                return {"type": "PE", "magic": "4d5a", "category": "executable"}
        return {"type": "DOS/MZ", "magic": "4d5a", "category": "executable"}
    for magic, name, category in (
        (b"\xfe\xed\xfa\xce", "Mach-O 32", "executable"),
        (b"\xfe\xed\xfa\xcf", "Mach-O 64", "executable"),
        (b"\xcf\xfa\xed\xfe", "Mach-O 64 LE", "executable"),
        (b"\xca\xfe\xba\xbe", "Mach-O Universal", "executable"),
        (b"%PDF", "PDF", "document"),
        (b"PK\x03\x04", "ZIP", "archive"),
        (b"\x1f\x8b", "GZIP", "archive"),
        (b"Rar!", "RAR", "archive"),
        (b"7z\xbc\xaf\x27\x1c", "7z", "archive"),
        (b"\x89PNG\r\n\x1a\n", "PNG", "image"),
        (b"\xff\xd8\xff", "JPEG", "image"),
        (b"GIF8", "GIF", "image"),
        (b"RIFF", "RIFF", "media"),
        (b"OggS", "OGG", "media"),
        (b"ID3", "MP3", "media"),
        (b"\x00\x00\x01\x00", "ICO", "image"),
        (b"SQLite format 3\x00", "SQLite", "database"),
    ):
        if data.startswith(magic):
            return {"type": name, "magic": magic.hex(), "category": category}
    if data[:2] in (b"#!", b"#!"):
        return {"type": "Script", "magic": data[:2].hex(), "category": "script"}
    try:
        data[:1024].decode("utf-8")
        return {"type": "Text", "magic": "", "category": "text"}
    except UnicodeDecodeError:
        return {"type": "Binary", "magic": data[:4].hex(), "category": "binary"}


def extract_strings(data: bytes, min_length: int = 4, limit: int = 500) -> List[str]:
    text = data.decode("latin-1", errors="ignore")
    values = re.findall(r"[ -~]{%d,}" % min_length, text)
    output: List[str] = []
    seen = set()
    for value in values:
        value = value.strip()
        if not value or value in seen:
            continue
        seen.add(value)
        output.append(value[:300])
        if len(output) >= limit:
            break
    return output


def extract_indicators(strings: List[str]) -> Dict[str, List[str]]:
    joined = "\n".join(strings)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", joined, re.I)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)))
    emails = sorted(set(re.findall(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", joined)))
    domains = sorted(
        set(
            value.lower()
            for value in re.findall(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", joined, re.I)
        )
    )
    return {"urls": urls[:50], "ips": ips[:50], "emails": emails[:50], "domains": domains[:50]}


SUSPICIOUS_KEYWORDS = (
    "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "virtualalloc", "virtualprotect", "createremotethread", "writeprocessmemory",
    "shellexecute", "urldownloadtofile", "winhttp", "wininet", "internetopen",
    "base64", "frombase64string", "invoke-expression", "downloadstring",
    "chmod +x", "nc -e", "bash -i", "curl ", "wget ", "eval(",
)


def suspicious_hits(strings: List[str]) -> List[str]:
    joined = "\n".join(strings).lower()
    return [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in joined]
