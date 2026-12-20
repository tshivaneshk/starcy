#!/usr/bin/env python3
"""Thin LIEF metadata extraction sidecar for Starcy.

Emits deterministic JSON over stdout for ELF, DEX, and OAT binaries.
If the ``lief`` package is not installed, emits a structured JSON
availability payload and exits cleanly with status code 0.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def emit_json(payload: dict[str, Any]) -> None:
    """Write deterministic UTF-8 JSON to stdout."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _detect_format(binary: Any, lief_mod: Any) -> str:
    fmt = getattr(binary, "format", None)
    if fmt is not None:
        name = getattr(fmt, "name", str(fmt)).upper()
        if "ELF" in name:
            return "ELF"
        if "DEX" in name:
            return "DEX"
        if "OAT" in name:
            return "OAT"
        return name
    if hasattr(lief_mod, "DEX") and isinstance(binary, lief_mod.DEX.File):
        return "DEX"
    if hasattr(lief_mod, "OAT") and isinstance(binary, lief_mod.OAT.Binary):
        return "OAT"
    return "UNKNOWN"


def _elf_security_flags(binary: Any, lief_mod: Any) -> dict[str, Any]:
    nx: bool | None = None
    try:
        nx = bool(binary.has_nx)
    except Exception:
        nx = None

    pie: bool | None = None
    try:
        pie = bool(binary.is_pie)
    except Exception:
        pie = None

    relro = "none"
    try:
        has_gnu_relro = any(
            getattr(seg.type, "name", "") == "GNU_RELRO"
            for seg in getattr(binary, "segments", [])
        )
        if has_gnu_relro:
            relro = "partial"
            bind_now = False
            for entry in getattr(binary, "dynamic_entries", []):
                tag_name = getattr(entry.tag, "name", "")
                if tag_name == "BIND_NOW":
                    bind_now = True
                    break
                if tag_name == "FLAGS" and getattr(entry, "value", 0) & 0x8:
                    bind_now = True
                    break
                if tag_name == "FLAGS_1" and getattr(entry, "value", 0) & 0x1:
                    bind_now = True
                    break
            if bind_now:
                relro = "full"
    except Exception:
        relro = "unknown"

    canary: bool | None = None
    fortify: bool | None = None
    stripped: bool | None = None
    try:
        sym_names = {
            s.name for s in getattr(binary, "symbols", []) if getattr(s, "name", "")
        }
        imp_names = {
            getattr(s, "name", "")
            for s in getattr(binary, "imported_symbols", [])
            if getattr(s, "name", "")
        }
        all_names = sym_names | imp_names
        canary = any(
            name in ("__stack_chk_fail", "__stack_chk_guard") for name in all_names
        )
        fortify = any(name.endswith("_chk") and name.startswith("__") for name in all_names)
        static_syms = list(getattr(binary, "symtab_symbols", []))
        stripped = len(static_syms) == 0
    except Exception:
        pass

    return {
        "canary": canary,
        "fortify": fortify,
        "nx": nx,
        "pie": pie,
        "relro": relro,
        "stripped": stripped,
    }


def _extract_elf(binary: Any, lief_mod: Any, path: Path) -> dict[str, Any]:
    header = getattr(binary, "header", None)
    arch = "unknown"
    if header is not None:
        machine = getattr(header, "machine_type", None)
        if machine is not None:
            arch = getattr(machine, "name", str(machine))

    entrypoint = getattr(binary, "entrypoint", None)
    if entrypoint is not None:
        try:
            entrypoint = int(entrypoint)
        except Exception:
            entrypoint = None

    libraries = sorted(
        {str(lib) for lib in getattr(binary, "libraries", []) if lib}
    )
    imports = sorted(
        {
            str(sym.name)
            for sym in getattr(binary, "imported_symbols", [])
            if getattr(sym, "name", "")
        }
    )
    exports = sorted(
        {
            str(sym.name)
            for sym in getattr(binary, "exported_symbols", [])
            if getattr(sym, "name", "")
        }
    )

    sections: list[dict[str, Any]] = []
    for sec in getattr(binary, "sections", []):
        name = getattr(sec, "name", "") or ""
        size = int(getattr(sec, "size", 0) or 0)
        vaddr = int(getattr(sec, "virtual_address", 0) or 0)
        raw_flags = getattr(sec, "flags", 0)
        flags = int(raw_flags) if isinstance(raw_flags, int) else str(raw_flags)
        sections.append(
            {
                "flags": flags,
                "name": name,
                "size": size,
                "virtual_address": vaddr,
            }
        )
    sections.sort(key=lambda item: (item["virtual_address"], item["name"]))

    return {
        "arch": arch,
        "entrypoint": entrypoint,
        "exports": exports,
        "format": "ELF",
        "imports": imports,
        "libraries": libraries,
        "path": str(path),
        "sections": sections,
        "security_flags": _elf_security_flags(binary, lief_mod),
        "status": "ok",
    }


def _extract_dex(dex_obj: Any, path: Path) -> dict[str, Any]:
    header = getattr(dex_obj, "header", None)
    version = None
    if header is not None:
        raw_magic = getattr(header, "magic", None)
        if raw_magic is not None:
            try:
                version = bytes(raw_magic).decode("ascii", errors="replace").strip("\x00")
            except Exception:
                version = str(raw_magic)

    classes = list(getattr(dex_obj, "classes", []))
    methods = list(getattr(dex_obj, "methods", []))
    strings = list(getattr(dex_obj, "strings", []))

    return {
        "arch": "dalvik",
        "dex_metadata": {
            "classes_count": len(classes),
            "methods_count": len(methods),
            "strings_count": len(strings),
            "version": version,
        },
        "entrypoint": None,
        "exports": sorted({getattr(c, "fullname", "") for c in classes if getattr(c, "fullname", "")}),
        "format": "DEX",
        "imports": [],
        "libraries": [],
        "path": str(path),
        "sections": [],
        "security_flags": {
            "canary": None,
            "fortify": None,
            "nx": None,
            "pie": None,
            "relro": "unknown",
            "stripped": None,
        },
        "status": "ok",
    }


def _extract_oat(oat_obj: Any, path: Path) -> dict[str, Any]:
    dex_files = list(getattr(oat_obj, "dex_files", []))
    header = getattr(oat_obj, "header", None)
    arch = "unknown"
    if header is not None:
        isa = getattr(header, "instruction_set", None)
        if isa is not None:
            arch = getattr(isa, "name", str(isa))

    classes_count = 0
    methods_count = 0
    strings_count = 0
    for df in dex_files:
        classes_count += len(list(getattr(df, "classes", [])))
        methods_count += len(list(getattr(df, "methods", [])))
        strings_count += len(list(getattr(df, "strings", [])))

    return {
        "arch": arch,
        "dex_metadata": {
            "classes_count": classes_count,
            "dex_files_count": len(dex_files),
            "methods_count": methods_count,
            "strings_count": strings_count,
        },
        "entrypoint": None,
        "exports": [],
        "format": "OAT",
        "imports": [],
        "libraries": [],
        "path": str(path),
        "sections": [],
        "security_flags": {
            "canary": None,
            "fortify": None,
            "nx": None,
            "pie": None,
            "relro": "unknown",
            "stripped": None,
        },
        "status": "ok",
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract deterministic ELF/DEX/OAT metadata as JSON using LIEF."
    )
    parser.add_argument("path", help="Path to target ELF, DEX, or OAT file.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    try:
        import lief  # type: ignore[import-not-found]
    except ImportError:
        emit_json(
            {
                "error": "lief not installed",
                "fix": "pip install lief",
                "status": "unavailable",
            }
        )
        return 0

    target = Path(args.path)
    if not target.is_file():
        emit_json(
            {
                "error": "file not found",
                "path": str(target),
                "status": "error",
            }
        )
        return 1

    try:
        binary = lief.parse(str(target))
        if binary is None:
            if hasattr(lief, "DEX") and hasattr(lief.DEX, "parse"):
                dex_obj = lief.DEX.parse(str(target))
                if dex_obj is not None:
                    emit_json(_extract_dex(dex_obj, target))
                    return 0
            if hasattr(lief, "OAT") and hasattr(lief.OAT, "parse"):
                oat_obj = lief.OAT.parse(str(target))
                if oat_obj is not None:
                    emit_json(_extract_oat(oat_obj, target))
                    return 0
            emit_json(
                {
                    "error": "unsupported or unrecognized binary format",
                    "path": str(target),
                    "status": "error",
                }
            )
            return 1

        fmt = _detect_format(binary, lief)
        if fmt == "ELF":
            emit_json(_extract_elf(binary, lief, target))
            return 0
        if fmt == "DEX":
            emit_json(_extract_dex(binary, target))
            return 0
        if fmt == "OAT":
            emit_json(_extract_oat(binary, target))
            return 0

        emit_json(
            {
                "arch": "unknown",
                "entrypoint": None,
                "exports": [],
                "format": fmt,
                "imports": [],
                "libraries": [],
                "path": str(target),
                "sections": [],
                "security_flags": {
                    "canary": None,
                    "fortify": None,
                    "nx": None,
                    "pie": None,
                    "relro": "unknown",
                    "stripped": None,
                },
                "status": "ok",
            }
        )
        return 0
    except Exception as exc:
        emit_json(
            {
                "error": str(exc),
                "path": str(target),
                "status": "error",
            }
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
