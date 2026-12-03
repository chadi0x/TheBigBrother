"""Native VX.2 media forensics: image analysis, steganography and OCR.

All processing is local. Files arrive as base64 through the shared file helper.
"""
from __future__ import annotations

import io
import re
from typing import Any, Dict, List

from PIL import ExifTags, Image, ImageChops, ImageFilter

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes, shannon_entropy
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry


def _open_image(data: bytes) -> Image.Image:
    image = Image.open(io.BytesIO(data))
    image.load()
    return image


def _ela_score(image: Image.Image) -> float:
    buffer = io.BytesIO()
    image.convert("RGB").save(buffer, format="JPEG", quality=90)
    buffer.seek(0)
    recompressed = Image.open(buffer).convert("RGB")
    difference = ImageChops.difference(image.convert("RGB"), recompressed)
    histogram = difference.convert("L").histogram()
    total = sum(histogram) or 1
    mean = sum(index * value for index, value in enumerate(histogram)) / total
    return round(mean, 2)


def _noise_score(image: Image.Image) -> float:
    gray = image.convert("L")
    residual = ImageChops.difference(gray, gray.filter(ImageFilter.MedianFilter(size=3)))
    histogram = residual.histogram()
    total = sum(histogram) or 1
    return round(sum(index * value for index, value in enumerate(histogram)) / total, 2)


def _trailing_bytes(data: bytes) -> int:
    if data.startswith(b"\x89PNG"):
        marker = data.rfind(b"IEND")
        return max(0, len(data) - (marker + 8)) if marker >= 0 else 0
    if data.startswith(b"\xff\xd8"):
        marker = data.rfind(b"\xff\xd9")
        return max(0, len(data) - (marker + 2)) if marker >= 0 else 0
    if data.startswith(b"GIF8"):
        marker = data.rfind(b"\x3b")
        return max(0, len(data) - (marker + 1)) if marker >= 0 else 0
    return 0


class ImageForensicsTool:
    spec = ToolSpec(
        id="image_forensics",
        name="Image Forensics",
        pack="geoint",
        description="Inspect an image for EXIF/GPS, editing software, ELA/noise anomalies, quantization and trailing data.",
        inputs=[InputField(name="target", label="IMAGE FILE", placeholder="Choose an image…", type="file")],
        mode="local",
        auth="none",
        risk="low",
        tags=["geoint", "image", "forensics", "exif", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local Pillow analysis"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Provide an image file.", risk=make_risk(0))
        try:
            image = _open_image(data)
        except Exception as exc:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary=f"Could not decode the image: {type(exc).__name__}: {exc}", risk=make_risk(0))
        exif_raw = image.getexif()
        exif: Dict[str, str] = {}
        for key, value in exif_raw.items():
            tag = ExifTags.TAGS.get(key, str(key))
            if isinstance(value, bytes):
                continue
            exif[str(tag)] = str(value)[:300]
        gps = bool(exif_raw.get_ifd(0x8825))
        software = exif.get("Software", "")
        make = exif.get("Make", "")
        model = exif.get("Model", "")
        timestamp = exif.get("DateTime", "") or exif.get("DateTimeOriginal", "")
        ela = _ela_score(image)
        noise = _noise_score(image)
        trailing = _trailing_bytes(data)
        findings: List[Finding] = []
        score = 0
        if gps:
            score += 35
            findings.append(Finding(severity="high", title="GPS metadata present", detail="EXIF GPS IFD is populated.", recommendation="Strip location metadata before publishing and treat it as sensitive.", tags=["exif", "gps", "privacy"], confidence=0.95))
        if software and re.search(r"photoshop|gimp|lightroom|affinity|pixelmator|snapseed", software, re.I):
            score += 18
            findings.append(Finding(severity="medium", title="Editing software disclosed", detail=software[:200], recommendation="Consider whether the edit history matters to authenticity.", tags=["exif", "editing"], confidence=0.9))
        if ela >= 18:
            score += 20
            findings.append(Finding(severity="medium", title="High ELA residual", detail=f"Mean ELA residual {ela}; possible splicing or recompression.", recommendation="Inspect the image visually and compare with the original.", tags=["ela", "tamper"], confidence=0.6))
        if trailing > 256:
            score += 30
            findings.append(Finding(severity="high", title="Data appended after image end", detail=f"{trailing} trailing byte(s) after the image terminator.", recommendation="Extract the trailing payload and scan it separately.", tags=["steganography", "trailing-data"], confidence=0.85))
        if not findings:
            findings.append(Finding(severity="info", title="No strong image anomaly", detail=f"{image.format} {image.width}x{image.height}; ELA {ela}, noise {noise}.", confidence=0.6))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{image.format or 'image'} {image.width}x{image.height}",
            risk=make_risk(min(100, score), confidence=0.8),
            summary=f"Image forensics: {image.format} {image.width}x{image.height}, GPS={'yes' if gps else 'no'}, ELA={ela}, trailing={trailing} bytes.",
            findings=findings,
            data={
                "format": image.format,
                "mode": image.mode,
                "width": image.width,
                "height": image.height,
                "hashes": hashes(data),
                "exif": exif,
                "gps": gps,
                "make": make,
                "model": model,
                "software": software,
                "timestamp": timestamp,
                "ela_score": ela,
                "noise_score": noise,
                "trailing_bytes": trailing,
                "entropy": shannon_entropy(data),
                "quantization_tables": len(getattr(image, "quantization", {}) or {}),
            },
            sources=[{"name": "Local Pillow analysis", "status": "ok"}],
        ).sort_findings()


class StegHunterTool:
    spec = ToolSpec(
        id="steg_hunter",
        name="Steganography Hunter",
        pack="geoint",
        description="Find trailing payloads, embedded archive/document signatures, high entropy and LSB anomalies in media.",
        inputs=[InputField(name="target", label="IMAGE / AUDIO FILE", placeholder="Choose a file…", type="file")],
        mode="local",
        auth="none",
        risk="low",
        tags=["geoint", "steganography", "forensics", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local byte analysis"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Provide a media file.", risk=make_risk(0))
        signatures = {
            "ZIP": b"PK\x03\x04",
            "PDF": b"%PDF",
            "RAR": b"Rar!",
            "7z": b"7z\xbc\xaf\x27\x1c",
            "GZIP": b"\x1f\x8b",
            "PE": b"MZ",
            "ELF": b"\x7fELF",
            "SQLite": b"SQLite format 3\x00",
            "PNG": b"\x89PNG\r\n\x1a\n",
            "JPEG": b"\xff\xd8\xff",
        }
        embedded = []
        for name, magic in signatures.items():
            start = data.find(magic, 1)
            if start > 0:
                embedded.append({"type": name, "offset": start})
        trailing = _trailing_bytes(data)
        entropy = shannon_entropy(data)
        sample = data[:2_000_000]
        lsb_ones = sum(bin(byte & 1).count("1") for byte in sample)
        lsb_ratio = round(lsb_ones / max(1, len(sample)), 4)
        findings: List[Finding] = []
        score = 0
        external = [item for item in embedded if item["type"] not in ("PNG", "JPEG")]
        if external:
            score += 45
            findings.append(Finding(severity="high", title="Embedded file signature", detail=", ".join(f"{item['type']}@{item['offset']}" for item in external[:10]), recommendation="Carve the embedded payload and scan it in an isolated environment.", tags=["steganography", "carving"], confidence=0.8))
        if trailing > 256:
            score += 35
            findings.append(Finding(severity="high", title="Trailing data after media end", detail=f"{trailing} byte(s) appended.", recommendation="Extract and hash the trailing segment; it often hides archives or scripts.", tags=["steganography", "trailing-data"], confidence=0.85))
        if entropy >= 7.9:
            score += 15
            findings.append(Finding(severity="medium", title="Very high entropy", detail=f"Shannon entropy {entropy} bits/byte.", recommendation="High entropy is expected for compressed media; correlate with the other signals.", tags=["entropy"], confidence=0.5))
        if 0.48 <= lsb_ratio <= 0.52 and len(sample) > 100_000:
            findings.append(Finding(severity="info", title="LSB ratio near random", detail=f"LSB ones ratio {lsb_ratio}.", confidence=0.4))
        if not findings:
            findings.append(Finding(severity="info", title="No obvious steganography signal", detail=f"Entropy {entropy}; trailing {trailing} bytes.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{len(data)} bytes",
            risk=make_risk(min(100, score), confidence=0.7),
            summary=f"Steg hunt: entropy {entropy}, trailing {trailing} bytes, {len(external)} external signature(s).",
            findings=findings,
            data={"size": len(data), "hashes": hashes(data), "entropy": entropy, "trailing_bytes": trailing, "embedded": embedded, "lsb_ratio": lsb_ratio},
            sources=[{"name": "Local byte analysis", "status": "ok"}],
        ).sort_findings()


class OcrExtractTool:
    spec = ToolSpec(
        id="ocr_extract",
        name="OCR Extract",
        pack="geoint",
        description="Extract text from an image with local OCR when available, plus image metadata and hashes.",
        inputs=[InputField(name="target", label="IMAGE FILE", placeholder="Choose an image…", type="file")],
        mode="local",
        auth="none",
        risk="low",
        tags=["geoint", "ocr", "image", "text", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local OCR (optional)"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if not data:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary="Provide an image file.", risk=make_risk(0))
        try:
            image = _open_image(data)
        except Exception as exc:
            return ResultEnvelope(tool=self.spec.id, target="", status="error", summary=f"Could not decode the image: {type(exc).__name__}: {exc}", risk=make_risk(0))
        text = ""
        available = False
        try:
            import pytesseract  # type: ignore

            text = pytesseract.image_to_string(image)[:20000]
            available = True
        except Exception:
            text = ""
        findings: List[Finding] = []
        if text.strip():
            findings.append(Finding(severity="info", title="Text extracted", detail=f"{len(text.split())} word(s) recovered.", confidence=0.75))
        else:
            findings.append(Finding(severity="info", title="No OCR text", detail="Local OCR is unavailable or the image has no text.", confidence=0.5))
        return ResultEnvelope(
            tool=self.spec.id,
            target=f"{image.format or 'image'} {image.width}x{image.height}",
            risk=make_risk(0, confidence=0.6),
            summary=f"OCR: {len(text)} character(s) from {image.width}x{image.height} {image.format}; engine={'available' if available else 'unavailable'}.",
            findings=findings,
            data={"text": text, "characters": len(text), "ocr_available": available, "width": image.width, "height": image.height, "format": image.format, "hashes": hashes(data)},
            sources=[{"name": "Local OCR (optional)", "status": "ok" if available else "degraded"}],
        ).sort_findings()


def register_tools() -> None:
    for tool in (ImageForensicsTool(), StegHunterTool(), OcrExtractTool()):
        registry.register(tool, replace=True)
