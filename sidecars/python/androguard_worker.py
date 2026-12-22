#!/usr/bin/env python3
"""Thin Androguard analysis sidecar for Starcy.

Emits deterministic JSON over stdout containing package metadata, call graph
edges, xrefs, external API usage, permission-to-API mappings, unused
permissions, and detected library fingerprints.
If the ``androguard`` package is not installed, emits a structured JSON
availability payload and exits cleanly with status code 0.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

MAX_METADATA_ENTRIES = 512
MAX_METADATA_BYTES = 8192
MAX_CALL_GRAPH_EDGES = 50000
MAX_XREFS = 50000
MAX_API_CALLERS = 50

_VERSION_FILENAME_RE = re.compile(r"^META-INF/([A-Za-z0-9_.\-]+)_([A-Za-z0-9_.\-]+)\.version$")
_POM_PROPS_RE = re.compile(r"^META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
_CLEAN_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$")


def emit_json(payload: dict[str, Any]) -> None:
    """Write deterministic UTF-8 JSON to stdout."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _format_method(method_obj: Any) -> str:
    """Format an Androguard EncodedMethod / ExternalMethod deterministically."""
    class_name = str(getattr(method_obj, "class_name", "") or "")
    name = str(getattr(method_obj, "name", "") or "")
    descriptor = str(getattr(method_obj, "descriptor", "") or "")
    if class_name and name:
        return f"{class_name}->{name}{descriptor}"
    full = getattr(method_obj, "full_name", None)
    if full:
        return str(full)
    return str(method_obj)


def _extract_libraries_from_zip(apk_path: Path) -> list[dict[str, Any]]:
    """Extract Maven/version coordinates safely from APK META-INF entries."""
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            inspected = 0
            for info in zf.infolist():
                if inspected >= MAX_METADATA_ENTRIES:
                    break
                name = info.filename
                if not name.startswith("META-INF/"):
                    continue
                if info.file_size > MAX_METADATA_BYTES or info.file_size <= 0:
                    continue

                ver_match = _VERSION_FILENAME_RE.match(name)
                if ver_match:
                    inspected += 1
                    group, artifact = ver_match.group(1), ver_match.group(2)
                    try:
                        raw = zf.read(info)[:MAX_METADATA_BYTES]
                        version = raw.decode("utf-8", errors="replace").strip().splitlines()[0].strip()
                    except Exception:
                        continue
                    if not _CLEAN_VERSION_RE.match(version):
                        continue
                    key = (group, artifact, version)
                    seen.setdefault(
                        key,
                        {
                            "artifact": artifact,
                            "confidence": "high",
                            "group": group,
                            "source": name,
                            "version": version,
                        },
                    )
                    continue

                pom_match = _POM_PROPS_RE.match(name)
                if pom_match:
                    inspected += 1
                    group_fallback, artifact_fallback = pom_match.group(1), pom_match.group(2)
                    try:
                        raw = zf.read(info)[:MAX_METADATA_BYTES]
                        text = raw.decode("utf-8", errors="replace")
                    except Exception:
                        continue
                    props: dict[str, str] = {}
                    for line in text.splitlines():
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#") or "=" not in stripped:
                            continue
                        k, v = stripped.split("=", 1)
                        props[k.strip()] = v.strip()
                    group = props.get("groupId") or group_fallback
                    artifact = props.get("artifactId") or artifact_fallback
                    version = props.get("version") or ""
                    if not version or not _CLEAN_VERSION_RE.match(version):
                        continue
                    key = (group, artifact, version)
                    seen.setdefault(
                        key,
                        {
                            "artifact": artifact,
                            "confidence": "high",
                            "group": group,
                            "source": name,
                            "version": version,
                        },
                    )
    except Exception:
        return []

    return sorted(
        seen.values(),
        key=lambda item: (item["group"], item["artifact"], item["version"], item["source"]),
    )


def _extract_class_prefix_libraries(dx: Any, existing: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Supplement META-INF coordinates with package-level class fingerprints."""
    known_groups = {item["group"] for item in existing}
    prefix_map = {
        "Lcom/google/gson/": ("com.google.code.gson", "gson"),
        "Lokhttp3/": ("com.squareup.okhttp3", "okhttp"),
        "Lretrofit2/": ("com.squareup.retrofit2", "retrofit"),
        "Lorg/apache/commons/": ("org.apache.commons", "commons"),
        "Lcom/fasterxml/jackson/": ("com.fasterxml.jackson.core", "jackson"),
        "Lcom/squareup/picasso/": ("com.squareup.picasso", "picasso"),
        "Lcom/bumptech/glide/": ("com.github.bumptech.glide", "glide"),
        "Lorg/bouncycastle/": ("org.bouncycastle", "bcprov"),
        "Lio/netty/": ("io.netty", "netty"),
        "Lorg/json/": ("org.json", "json"),
    }
    found: dict[tuple[str, str], dict[str, Any]] = {}
    try:
        for cls in dx.get_classes():
            cname = str(getattr(cls, "name", "") or "")
            for prefix, (group, artifact) in prefix_map.items():
                if cname.startswith(prefix) and group not in known_groups:
                    found.setdefault(
                        (group, artifact),
                        {
                            "artifact": artifact,
                            "confidence": "medium",
                            "group": group,
                            "source": f"dex-prefix:{prefix}",
                            "version": None,
                        },
                    )
    except Exception:
        pass

    merged = list(existing) + sorted(
        found.values(),
        key=lambda item: (item["group"], item["artifact"]),
    )
    return merged


def _extract_call_graph_and_xrefs(dx: Any) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Build deterministic call graph edges and method xrefs."""
    edge_set: set[tuple[str, str]] = set()
    xref_set: set[tuple[str, str]] = set()

    try:
        for method in dx.get_methods():
            caller = _format_method(method)
            for _ref_class, callee_method, _offset in method.get_xref_to():
                callee = _format_method(callee_method)
                if len(edge_set) < MAX_CALL_GRAPH_EDGES:
                    edge_set.add((caller, callee))
                if len(xref_set) < MAX_XREFS:
                    xref_set.add((callee, caller))
    except Exception:
        pass

    call_graph = [
        {"callee": callee, "caller": caller}
        for caller, callee in sorted(edge_set)
    ]
    xrefs = [
        {"caller": caller, "target": target}
        for target, caller in sorted(xref_set)
    ]
    return call_graph, xrefs


def _extract_api_usage(dx: Any) -> list[dict[str, Any]]:
    """Collect external API calls and their callers."""
    usage: dict[str, set[str]] = {}
    try:
        for ext_method in dx.get_external_methods():
            api_sig = _format_method(ext_method)
            callers = usage.setdefault(api_sig, set())
            for _ref_class, caller_method, _offset in ext_method.get_xref_from():
                if len(callers) >= MAX_API_CALLERS:
                    break
                callers.add(_format_method(caller_method))
    except Exception:
        pass

    return [
        {"api": api, "callers": sorted(callers)}
        for api, callers in sorted(usage.items())
        if callers
    ]


def _extract_permission_map(apk: Any, dx: Any) -> tuple[dict[str, list[dict[str, str]]], list[str]]:
    """Build permission -> API usage map and identify declared-but-unused permissions."""
    declared: set[str] = set()
    try:
        for perm in apk.get_permissions() or []:
            if perm:
                declared.add(str(perm))
    except Exception:
        pass

    perm_map: dict[str, set[tuple[str, str]]] = {}

    def _record(perm_name: str, method_name: str, api_name: str) -> None:
        if not perm_name:
            return
        perm_map.setdefault(perm_name, set()).add((method_name, api_name))

    try:
        if hasattr(dx, "get_permission_usage"):
            usage_entries = dx.get_permission_usage(list(declared)) if declared else []
            for entry in usage_entries or []:
                perm_name = str(getattr(entry, "permission", "") or "")
                method_name = _format_method(entry)
                _record(perm_name, method_name, method_name)
    except Exception:
        pass

    if not perm_map:
        try:
            perm_dict = dx.get_permissions()
            if isinstance(perm_dict, dict):
                for perm_name, entries in perm_dict.items():
                    for item in entries or []:
                        if isinstance(item, tuple) and len(item) >= 2:
                            api_name = _format_method(item[1])
                            method_name = _format_method(item[0])
                        else:
                            api_name = _format_method(item)
                            method_name = api_name
                        _record(str(perm_name), method_name, api_name)
        except Exception:
            pass

    normalized_map: dict[str, list[dict[str, str]]] = {
        perm: [{"api": api, "method": method} for method, api in sorted(pairs)]
        for perm, pairs in sorted(perm_map.items())
    }
    # If permission mapping returned empty (e.g. Androguard version mismatch or
    # missing API mapping), never claim every declared permission is unused.
    if not normalized_map:
        unused: list[str] = []
    else:
        unused = sorted(
            perm for perm in declared if perm not in normalized_map or not normalized_map[perm]
        )
    return normalized_map, unused


def _silence_androguard_logging() -> None:
    """Prevent Androguard log messages from polluting stdout."""
    try:
        from loguru import logger as loguru_logger  # type: ignore[import-not-found]

        loguru_logger.remove()
    except Exception:
        pass


def analyze_apk(apk_path: Path) -> dict[str, Any]:
    """Run Androguard analysis on the given APK and return normalized data."""
    from androguard.misc import AnalyzeAPK  # type: ignore[import-not-found]

    _silence_androguard_logging()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        apk, _dex_list, dx = AnalyzeAPK(str(apk_path))

    package_name = ""
    try:
        package_name = str(apk.get_package() or "")
    except Exception:
        package_name = ""

    call_graph, xrefs = _extract_call_graph_and_xrefs(dx)
    api_usage = _extract_api_usage(dx)
    permission_to_api, unused_permissions = _extract_permission_map(apk, dx)
    zip_libs = _extract_libraries_from_zip(apk_path)
    libraries = _extract_class_prefix_libraries(dx, zip_libs)

    return {
        "api_usage": api_usage,
        "call_graph": call_graph,
        "libraries": libraries,
        "package_name": package_name,
        "permission_to_api": permission_to_api,
        "status": "ok",
        "unused_permissions": unused_permissions,
        "xrefs": xrefs,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract deterministic Androguard analysis metadata as JSON."
    )
    parser.add_argument("apk_path", help="Path to target APK file.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    try:
        import androguard  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        emit_json(
            {
                "error": "androguard not installed",
                "fix": "pip install androguard",
                "status": "unavailable",
            }
        )
        return 0

    target = Path(args.apk_path)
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
        result = analyze_apk(target)
        emit_json(result)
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
