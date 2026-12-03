"""Native VX.2 plugin: PE (Windows executable) analysis.

Parses DOS/COFF/optional headers, sections, imports, exports, data directories,
entropy and hardening flags. Local only.
"""
from __future__ import annotations

import datetime
import struct
from typing import Any, Dict, List, Tuple

from ...core.context import ToolContext
from ...core.files import decode_file_input, hashes, shannon_entropy
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

MACHINES = {0x14C: "x86", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "IA64"}
SUBSYSTEMS = {1: "Native", 2: "Windows GUI", 3: "Windows CUI", 7: "POSIX", 9: "Windows CE"}
SUSPICIOUS_IMPORTS = {
    "virtualalloc", "virtualprotect", "createremotethread", "writeprocessmemory",
    "shellexecutea", "shellexecutew", "winexec", "urldownloadtofilea", "urldownloadtofilew",
    "internetopena", "internetopenw", "winhttpopen", "wsastartup", "createtoolhelp32snapshot",
    "process32first", "process32next", "setwindowshookexa", "setwindowshookexw",
}
DIRECTORY_NAMES = (
    "export", "import", "resource", "exception", "security", "basereloc", "debug",
    "architecture", "globalptr", "tls", "load_config", "bound_import", "iat",
    "delay_import", "clr", "reserved",
)


def _u16(data: bytes, offset: int) -> int:
    try:
        return struct.unpack_from("<H", data, offset)[0]
    except struct.error:
        return 0


def _u32(data: bytes, offset: int) -> int:
    try:
        return struct.unpack_from("<I", data, offset)[0]
    except struct.error:
        return 0


def _u64(data: bytes, offset: int) -> int:
    try:
        return struct.unpack_from("<Q", data, offset)[0]
    except struct.error:
        return 0


def _cstring(data: bytes, offset: int, limit: int = 256) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = min(len(data), offset + limit)
    chunk = data[offset:end]
    zero = chunk.find(b"\x00")
    if zero >= 0:
        chunk = chunk[:zero]
    return chunk.decode("utf-8", errors="replace").strip()


def _rva_to_offset(rva: int, sections: List[Dict[str, Any]]) -> int:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            return section["raw_pointer"] + (rva - start)
    return 0


def _parse_imports(data: bytes, directory: Tuple[int, int], sections: List[Dict[str, Any]], is_64: bool) -> Dict[str, List[str]]:
    rva, size = directory
    imports: Dict[str, List[str]] = {}
    if not rva or not size:
        return imports
    offset = _rva_to_offset(rva, sections)
    if not offset:
        return imports
    for index in range(50):
        desc = offset + index * 20
        if desc + 20 > len(data):
            break
        original_first_thunk, name_rva, first_thunk, _name2, _first = struct.unpack_from("<IIIII", data, desc)
        if not any((original_first_thunk, name_rva, first_thunk)):
            break
        dll = _cstring(data, _rva_to_offset(name_rva, sections))
        if not dll:
            continue
        functions: List[str] = []
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = _rva_to_offset(thunk_rva, sections)
        step = 8 if is_64 else 4
        for thunk_index in range(200):
            entry_offset = thunk_offset + thunk_index * step
            value = _u64(data, entry_offset) if is_64 else _u32(data, entry_offset)
            if not value:
                break
            high_bit = 1 << (63 if is_64 else 31)
            if value & high_bit:
                functions.append(f"ordinal:{value & 0xFFFF}")
                continue
            hint_name = _rva_to_offset(value & 0x7FFFFFFF, sections)
            name = _cstring(data, hint_name + 2) if hint_name else ""
            if name:
                functions.append(name)
        imports[dll] = functions
    return imports


def _parse_exports(data: bytes, directory: Tuple[int, int], sections: List[Dict[str, Any]]) -> List[str]:
    rva, size = directory
    if not rva or not size:
        return []
    offset = _rva_to_offset(rva, sections)
    if not offset or offset + 40 > len(data):
        return []
    _flags, _ts, _major, _minor, _name, _base, _num_funcs, num_names, addr_funcs, addr_names, addr_ordinals = struct.unpack_from(
        "<IIHHIIIIIII", data, offset
    )
    names: List[str] = []
    names_offset = _rva_to_offset(addr_names, sections)
    for index in range(min(num_names, 200)):
        name_rva = _u32(data, names_offset + index * 4)
        name = _cstring(data, _rva_to_offset(name_rva, sections))
        if name:
            names.append(name)
    return names


class PeAnalysisTool:
    spec = ToolSpec(
        id="pe_analysis",
        name="PE Analysis",
        pack="forensics",
        description=(
            "Parse Windows PE headers, sections, imports, exports, entropy and "
            "hardening flags (ASLR, DEP, CFG, signatures, W+X sections)."
        ),
        inputs=[
            InputField(
                name="target",
                label="PE FILE",
                placeholder="Choose a .exe/.dll…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="sample.exe",
                required=False,
                default="sample.exe",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "pe", "windows", "malware", "binary", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local PE parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if len(data) < 64 or not data.startswith(b"MZ"):
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="The supplied file is not a valid PE (MZ header missing).",
                risk=make_risk(0),
            )
        pe_offset = _u32(data, 0x3C)
        if pe_offset <= 0 or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="The supplied file is not a valid PE (PE signature missing).",
                risk=make_risk(0),
            )
        coff = pe_offset + 4
        machine = _u16(data, coff)
        num_sections = _u16(data, coff + 2)
        timestamp = _u32(data, coff + 4)
        size_optional = _u16(data, coff + 16)
        characteristics = _u16(data, coff + 18)
        opt = coff + 20
        magic = _u16(data, opt)
        is_64 = magic == 0x20B
        if magic not in (0x10B, 0x20B):
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary=f"Unsupported PE optional-header magic: 0x{magic:x}.",
                risk=make_risk(0),
            )
        entry = _u32(data, opt + 16)
        image_base = _u64(data, opt + 24) if is_64 else _u32(data, opt + 28)
        subsystem = _u16(data, opt + 68)
        dll_characteristics = _u16(data, opt + 70)
        num_dirs = _u32(data, opt + (108 if is_64 else 92))
        dirs_offset = opt + (112 if is_64 else 96)
        dirs: List[Tuple[int, int]] = []
        for index in range(min(16, num_dirs)):
            dirs.append((_u32(data, dirs_offset + index * 8), _u32(data, dirs_offset + index * 8 + 4)))
        while len(dirs) < 16:
            dirs.append((0, 0))

        sections: List[Dict[str, Any]] = []
        section_offset = opt + size_optional
        for index in range(min(num_sections, 96)):
            base = section_offset + index * 40
            if base + 40 > len(data):
                break
            name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", errors="replace")
            virtual_size = _u32(data, base + 8)
            virtual_address = _u32(data, base + 12)
            raw_size = _u32(data, base + 16)
            raw_pointer = _u32(data, base + 20)
            section_flags = _u32(data, base + 36)
            raw = data[raw_pointer:raw_pointer + raw_size] if raw_pointer < len(data) else b""
            sections.append(
                {
                    "name": name,
                    "virtual_size": virtual_size,
                    "virtual_address": virtual_address,
                    "raw_size": raw_size,
                    "raw_pointer": raw_pointer,
                    "characteristics": section_flags,
                    "write": bool(section_flags & 0x80000000),
                    "execute": bool(section_flags & 0x20000000),
                    "entropy": shannon_entropy(raw[:1_000_000]),
                }
            )

        imports = _parse_imports(data, dirs[1], sections, is_64)
        exports = _parse_exports(data, dirs[0], sections)
        findings: List[Finding] = []
        score = 0
        for section in sections:
            if section["write"] and section["execute"]:
                score += 35
                findings.append(
                    Finding(
                        severity="high",
                        title=f"Writable and executable section: {section['name']}",
                        detail=f"Characteristics 0x{section['characteristics']:08x}.",
                        recommendation="Remove W+X permissions; this is common in packed or injected code.",
                        tags=["pe", "hardening"],
                        confidence=0.9,
                    )
                )
            if section["entropy"] >= 7.2 and section["raw_size"] > 4096:
                score += 12
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"High-entropy section: {section['name']}",
                        detail=f"Entropy {section['entropy']} over {section['raw_size']} bytes.",
                        recommendation="Inspect for packing or encryption; detonate in a sandbox.",
                        tags=["pe", "entropy", "packing"],
                        confidence=0.75,
                    )
                )
        suspicious = sorted(
            {
                name
                for functions in imports.values()
                for name in functions
                if name.lower() in SUSPICIOUS_IMPORTS
            }
        )
        if suspicious:
            score += 30
            findings.append(
                Finding(
                    severity="high",
                    title="Suspicious imported APIs",
                    detail=", ".join(suspicious[:15]),
                    recommendation="Review the API usage; this combination is common in loaders and injectors.",
                    tags=["pe", "imports", "malware"],
                    confidence=0.8,
                )
            )
        if not dirs[4][0]:
            score += 6
            findings.append(
                Finding(
                    severity="low",
                    title="No Authenticode signature directory",
                    detail="The PE has no security directory.",
                    recommendation="Verify provenance out of band before executing.",
                    tags=["pe", "signature"],
                    confidence=0.9,
                )
            )
        if not (dll_characteristics & 0x40):
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="ASLR not enabled",
                    detail="IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE is not set.",
                    recommendation="Rebuild with /DYNAMICBASE.",
                    tags=["pe", "hardening"],
                    confidence=0.85,
                )
            )
        if not (dll_characteristics & 0x100):
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="DEP/NX not enabled",
                    detail="IMAGE_DLLCHARACTERISTICS_NX_COMPAT is not set.",
                    recommendation="Rebuild with /NXCOMPAT.",
                    tags=["pe", "hardening"],
                    confidence=0.85,
                )
            )
        if dirs[9][0]:
            score += 8
            findings.append(
                Finding(
                    severity="medium",
                    title="TLS callbacks present",
                    detail="A TLS directory is present; TLS callbacks can run before the entry point.",
                    recommendation="Inspect the callbacks in a debugger/sandbox.",
                    tags=["pe", "tls"],
                    confidence=0.8,
                )
            )
        if dirs[14][0]:
            findings.append(
                Finding(
                    severity="info",
                    title=".NET / CLR header present",
                    detail="The PE contains managed (.NET) metadata.",
                    confidence=0.8,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No obvious PE hardening or import red flags",
                    detail="This is not a malware verdict; it only reflects the checks above.",
                    confidence=0.5,
                )
            )
        try:
            compiled = (
                datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).isoformat()
                if timestamp
                else ""
            )
        except (OverflowError, OSError, ValueError):
            compiled = ""
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "sample.exe"),
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"PE {MACHINES.get(machine, hex(machine))} {SUBSYSTEMS.get(subsystem, subsystem)}: "
                f"{len(sections)} section(s), {len(imports)} import DLL(s), {len(exports)} export(s), "
                f"compiled {compiled or 'unknown'}, risk {score}/100."
            ),
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "size": len(data),
                "hashes": hashes(data),
                "machine": MACHINES.get(machine, hex(machine)),
                "subsystem": SUBSYSTEMS.get(subsystem, subsystem),
                "characteristics": hex(characteristics),
                "dll_characteristics": hex(dll_characteristics),
                "optional_magic": "PE32+" if is_64 else "PE32",
                "entrypoint": hex(entry),
                "image_base": hex(image_base),
                "compiled_at": compiled,
                "sections": sections,
                "imports": imports,
                "exports": exports,
                "data_directories": {
                    DIRECTORY_NAMES[index]: {"rva": value[0], "size": value[1]}
                    for index, value in enumerate(dirs[:16])
                },
            },
            sources=[{"name": "Local PE parser", "status": "ok"}],
        ).sort_findings()


_TOOL = PeAnalysisTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
