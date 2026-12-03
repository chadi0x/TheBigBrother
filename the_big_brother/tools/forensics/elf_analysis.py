"""Native VX.2 plugin: ELF analysis.

Parses ELF headers, program headers, sections, interpreter, entropy and
hardening signals (PIE, NX, RELRO, stack canary, W+X segments). Local only.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List

from ...core.context import ToolContext
from ...core.files import decode_file_input, extract_strings, hashes, shannon_entropy, suspicious_hits
from ...core.models import Finding, InputField, ResultEnvelope, ToolSpec, make_risk
from ...core.registry import registry

MACHINES = {0x03: "x86", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "AArch64", 0xF3: "RISC-V"}
TYPES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_INTERP = 3
PF_X, PF_W, PF_R = 1, 2, 4


def _cstring(data: bytes, offset: int, limit: int = 256) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    chunk = data[offset:offset + limit]
    zero = chunk.find(b"\x00")
    if zero >= 0:
        chunk = chunk[:zero]
    return chunk.decode("utf-8", errors="replace").strip()


class ElfAnalysisTool:
    spec = ToolSpec(
        id="elf_analysis",
        name="ELF Analysis",
        pack="forensics",
        description=(
            "Parse Linux ELF headers, program/section headers, interpreter, "
            "entropy and hardening (PIE, NX, RELRO, canary, W+X segments)."
        ),
        inputs=[
            InputField(
                name="target",
                label="ELF FILE",
                placeholder="Choose a Linux binary…",
                type="file",
                hint="Sent as base64 to the local tool; nothing is uploaded.",
            ),
            InputField(
                name="filename",
                label="FILENAME",
                placeholder="sample.elf",
                required=False,
                default="sample.elf",
            ),
        ],
        mode="local",
        auth="none",
        risk="low",
        tags=["forensics", "elf", "linux", "malware", "binary", "local"],
        cache_ttl=0,
        sample="",
        sources=["Local ELF parser"],
        version="11.0.0a1",
    )

    async def run(self, ctx: ToolContext, params: Dict[str, Any]) -> ResultEnvelope:
        data = decode_file_input(params.get("target"), str(params.get("filename") or ""))
        if len(data) < 52 or not data.startswith(b"\x7fELF"):
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="The supplied file is not a valid ELF (magic missing).",
                risk=make_risk(0),
            )
        elf_class = data[4]
        endian = data[5]
        if elf_class not in (1, 2) or endian not in (1, 2):
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="Unsupported ELF class/endianness.",
                risk=make_risk(0),
            )
        is_64 = elf_class == 2
        fmt = "<" if endian == 1 else ">"
        try:
            if is_64:
                fields = struct.unpack_from(fmt + "HHIQQQIHHHHHH", data, 16)
            else:
                fields = struct.unpack_from(fmt + "HHIIIIIHHHHHH", data, 16)
        except struct.error:
            return ResultEnvelope(
                tool=self.spec.id,
                target=str(params.get("filename") or ""),
                status="error",
                summary="Truncated ELF header.",
                risk=make_risk(0),
            )
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = fields

        program_headers: List[Dict[str, Any]] = []
        for index in range(min(e_phnum, 128)):
            offset = e_phoff + index * e_phentsize
            try:
                if is_64:
                    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                        fmt + "IIQQQQQQ", data, offset
                    )
                else:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = struct.unpack_from(
                        fmt + "IIIIIIII", data, offset
                    )
            except struct.error:
                break
            program_headers.append(
                {
                    "type": hex(p_type),
                    "flags": {"read": bool(p_flags & PF_R), "write": bool(p_flags & PF_W), "execute": bool(p_flags & PF_X)},
                    "offset": p_offset,
                    "vaddr": hex(p_vaddr),
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                }
            )
        interpreter = ""
        for header in program_headers:
            if int(header["type"], 16) == PT_INTERP:
                interpreter = _cstring(data, header["offset"])
                break

        section_names: List[str] = []
        sections: List[Dict[str, Any]] = []
        if e_shnum and e_shoff and e_shentsize:
            raw_sections: List[Dict[str, Any]] = []
            for index in range(min(e_shnum, 256)):
                offset = e_shoff + index * e_shentsize
                try:
                    if is_64:
                        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _link, _info, _align, _ent = struct.unpack_from(
                            fmt + "IIQQQQIIQQ", data, offset
                        )
                    else:
                        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _link, _info, _align, _ent = struct.unpack_from(
                            fmt + "IIIIIIIIII", data, offset
                        )
                except struct.error:
                    break
                raw_sections.append(
                    {
                        "name_offset": sh_name,
                        "type": sh_type,
                        "flags": sh_flags,
                        "addr": sh_addr,
                        "offset": sh_offset,
                        "size": sh_size,
                    }
                )
            if 0 <= e_shstrndx < len(raw_sections):
                strtab = raw_sections[e_shstrndx]
                for item in raw_sections:
                    name = _cstring(data, strtab["offset"] + item["name_offset"])
                    section_names.append(name)
                    raw = data[item["offset"]:item["offset"] + min(item["size"], 1_000_000)]
                    sections.append(
                        {
                            "name": name,
                            "type": item["type"],
                            "flags": item["flags"],
                            "addr": hex(item["addr"]),
                            "size": item["size"],
                            "entropy": shannon_entropy(raw) if raw else 0.0,
                        }
                    )

        gnu_stack = next((h for h in program_headers if int(h["type"], 16) == PT_GNU_STACK), None)
        nx = bool(gnu_stack and not gnu_stack["flags"]["execute"]) if gnu_stack else None
        relro = any(int(h["type"], 16) == PT_GNU_RELRO for h in program_headers)
        pie = e_type == 3
        canary = b"__stack_chk_fail" in data
        wx_segments = [h for h in program_headers if h["flags"]["write"] and h["flags"]["execute"]]
        strings = extract_strings(data)
        suspicious = suspicious_hits(strings)

        findings: List[Finding] = []
        score = 0
        executable_stack = bool(gnu_stack and gnu_stack["flags"]["execute"])
        if executable_stack:
            score += 45
            findings.append(
                Finding(
                    severity="high",
                    title="Executable stack",
                    detail="PT_GNU_STACK requests executable stack permissions.",
                    recommendation="Rebuild with a non-executable stack (GNU_STACK RWE -> RW).",
                    tags=["elf", "hardening", "nx"],
                    confidence=0.95,
                )
            )
        if wx_segments:
            score += 35
            findings.append(
                Finding(
                    severity="high",
                    title="Writable and executable segment",
                    detail=f"{len(wx_segments)} PT_LOAD segment(s) are W+X.",
                    recommendation="Split permissions and remove W+X mappings.",
                    tags=["elf", "hardening"],
                    confidence=0.9,
                )
            )
        if not pie:
            score += 12
            findings.append(
                Finding(
                    severity="medium",
                    title="ELF is not position-independent",
                    detail=f"e_type={TYPES.get(e_type, e_type)} (expected ET_DYN).",
                    recommendation="Build with -fPIE -pie.",
                    tags=["elf", "hardening", "pie"],
                    confidence=0.85,
                )
            )
        if not relro:
            score += 6
            findings.append(
                Finding(
                    severity="low",
                    title="No RELRO segment",
                    detail="PT_GNU_RELRO is absent.",
                    recommendation="Build with -Wl,-z,relro,-z,now.",
                    tags=["elf", "hardening", "relro"],
                    confidence=0.8,
                )
            )
        if not canary:
            score += 6
            findings.append(
                Finding(
                    severity="low",
                    title="No stack canary string",
                    detail="__stack_chk_fail was not found.",
                    recommendation="Compile with -fstack-protector-strong.",
                    tags=["elf", "hardening", "canary"],
                    confidence=0.7,
                )
            )
        for section in sections:
            if section["entropy"] >= 7.2 and section["size"] > 4096:
                score += 10
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"High-entropy section: {section['name'] or 'unnamed'}",
                        detail=f"Entropy {section['entropy']} over {section['size']} bytes.",
                        recommendation="Inspect for packing/encryption; detonate in a sandbox.",
                        tags=["elf", "entropy", "packing"],
                        confidence=0.75,
                    )
                )
                break
        if suspicious:
            score += 30
            findings.append(
                Finding(
                    severity="high",
                    title="Suspicious strings in ELF",
                    detail="Matched: " + ", ".join(suspicious[:12]),
                    recommendation="Treat as potentially malicious; inspect in an isolated environment.",
                    tags=["elf", "malware", "strings"],
                    confidence=0.8,
                )
            )
        if not any(section["name"] == ".symtab" for section in sections):
            findings.append(
                Finding(
                    severity="info",
                    title="Binary appears stripped",
                    detail="No .symtab section was found.",
                    confidence=0.7,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    severity="info",
                    title="No obvious ELF hardening or malware red flags",
                    detail="This is not a malware verdict; it only reflects the checks above.",
                    confidence=0.5,
                )
            )
        score = min(100, score)
        return ResultEnvelope(
            tool=self.spec.id,
            target=str(params.get("filename") or "sample.elf"),
            risk=make_risk(score, confidence=0.85),
            summary=(
                f"ELF {MACHINES.get(e_machine, hex(e_machine))} {TYPES.get(e_type, e_type)}: "
                f"{len(program_headers)} segment(s), {len(sections)} section(s), "
                f"PIE={pie}, NX={nx}, RELRO={relro}, canary={canary}, risk {score}/100."
            ),
            findings=findings,
            data={
                "filename": params.get("filename") or "",
                "size": len(data),
                "hashes": hashes(data),
                "class": "64-bit" if is_64 else "32-bit",
                "endianness": "little" if endian == 1 else "big",
                "type": TYPES.get(e_type, hex(e_type)),
                "machine": MACHINES.get(e_machine, hex(e_machine)),
                "entrypoint": hex(e_entry),
                "interpreter": interpreter,
                "hardening": {
                    "pie": pie,
                    "nx": nx,
                    "executable_stack": executable_stack,
                    "relro": relro,
                    "canary": canary,
                },
                "segments": program_headers,
                "sections": sections,
                "suspicious_strings": suspicious,
            },
            sources=[{"name": "Local ELF parser", "status": "ok"}],
        ).sort_findings()


_TOOL = ElfAnalysisTool()


def register_tool() -> None:
    registry.register(_TOOL, replace=True)


register_tool()
