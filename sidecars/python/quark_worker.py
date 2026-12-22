#!/usr/bin/env python3
"""Thin Quark Engine behavior-analysis sidecar for Starcy.

Emits deterministic JSON over stdout containing detected crime behavior chains.
If the ``quark`` package is not installed, emits a structured JSON availability
payload and exits cleanly with status code 0.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any


def emit_json(payload: dict[str, Any]) -> None:
    """Write deterministic UTF-8 JSON to stdout."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _normalize_api(value: Any) -> dict[str, str] | str | None:
    if value is None:
        return None
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in sorted(value.items())}
    return str(value)


def _normalize_string_list(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        return sorted({str(item) for item in value if item is not None})
    return [str(value)]


def _normalize_crime(entry: Any) -> dict[str, Any]:
    if isinstance(entry, dict):
        crime = str(entry.get("crime", "") or "")
        confidence = str(entry.get("confidence", "") or "")
        raw_score = entry.get("score", 0)
        try:
            score = float(raw_score)
        except Exception:
            score = 0.0
        register = entry.get("register")
        permissions = _normalize_string_list(entry.get("permissions"))
        native_api = _normalize_string_list(entry.get("native_api"))
        first_api = _normalize_api(entry.get("first_api"))
        second_api = _normalize_api(entry.get("second_api"))
        file_path = entry.get("file")
        line = entry.get("line")
        stages_passed = entry.get("stages_passed")
        caller = entry.get("caller")
    else:
        crime = str(getattr(entry, "crime", "") or "")
        confidence = str(getattr(entry, "confidence", "") or "")
        raw_score = getattr(entry, "score", 0)
        try:
            score = float(raw_score)
        except Exception:
            score = 0.0
        register = getattr(entry, "register", None)
        permissions = _normalize_string_list(getattr(entry, "permission", None))
        native_api = _normalize_string_list(getattr(entry, "native_api", None))
        first_api = _normalize_api(getattr(entry, "api", None) and entry.api[0] if len(getattr(entry, "api", [])) >= 1 else None)
        second_api = _normalize_api(getattr(entry, "api", None) and entry.api[1] if len(getattr(entry, "api", [])) >= 2 else None)
        file_path = getattr(entry, "file", None)
        line = getattr(entry, "line", None)
        stages_passed = getattr(entry, "stages_passed", None)
        caller = getattr(entry, "caller", None)

    return {
        "caller": str(caller) if caller else None,
        "confidence": confidence,
        "crime": crime,
        "file": str(file_path) if file_path is not None else None,
        "first_api": first_api,
        "line": int(line) if isinstance(line, int) else None,
        "native_api": native_api,
        "permissions": permissions,
        "register": register if register is not None else [],
        "score": score,
        "second_api": second_api,
        "stages_passed": int(stages_passed) if isinstance(stages_passed, int) else None,
    }


def _extract_call_graph_info(
    data: Any, rule_checker: Any, start_index: int = 0
) -> dict[str, Any]:
    """Extract caller method, API call sites, dex file, and registers for the current rule.

    Uses ``start_index`` so entries accumulated by earlier rules in
    ``data.quark_analysis.call_graph_analysis_list`` are never misattributed to
    this rule.
    """
    info: dict[str, Any] = {
        "caller": None,
        "file": "classes.dex",
        "register": [],
        "api_calls": [],
    }
    try:
        qa = getattr(data, "quark_analysis", None)
        if qa is None:
            return info
        cg_list = getattr(qa, "call_graph_analysis_list", None) or []
        rule_entries = cg_list[start_index:] if start_index < len(cg_list) else []
        for item in rule_entries:
            if not isinstance(item, dict):
                continue
            parent = item.get("parent")
            if parent is not None:
                class_name = str(getattr(parent, "class_name", "") or "")
                method_name = str(getattr(parent, "name", "") or "")
                desc = str(getattr(parent, "descriptor", "") or "")
                if class_name and method_name:
                    info["caller"] = f"{class_name}->{method_name}{desc}"
                dex_file = getattr(parent, "dex_file", None)
                if dex_file:
                    info["file"] = str(dex_file)
            for key in ("first_call", "second_call"):
                call_obj = item.get(key)
                if call_obj is not None:
                    call_cls = str(getattr(call_obj, "class_name", "") or "")
                    call_name = str(getattr(call_obj, "name", "") or "")
                    if call_cls and call_name:
                        info["api_calls"].append(f"{call_cls}->{call_name}")
            # Capture parameter/register flow strings when present
            params = item.get("first_params") or item.get("second_params") or item.get("register")
            if params:
                if isinstance(params, (list, tuple, set)):
                    info["register"] = [str(p) for p in params]
                else:
                    info["register"] = [str(params)]
            if info["caller"]:
                break
        if not info["caller"]:
            method_list = getattr(qa, "method_to_find", None) or []
            if method_list:
                m = method_list[0]
                if isinstance(m, (list, tuple)) and len(m) >= 2:
                    info["caller"] = f"{m[0]}->{m[1]}"
        _ = rule_checker
    except Exception:
        pass
    return info


def _find_rules_dir() -> Path | None:
    """Locate installed Quark rules directory if available."""
    try:
        from quark import config  # type: ignore[import-not-found]

        home_dir = Path(getattr(config, "HOME_DIR", ""))
        candidate = home_dir / "quark-rules" / "rules"
        if candidate.is_dir():
            return candidate
        alt = home_dir / "quark-rules"
        if alt.is_dir():
            return alt
    except Exception:
        pass
    return None


def analyze_apk(apk_path: Path) -> dict[str, Any]:
    """Run Quark Engine rules against the APK and return normalized crimes."""
    from quark.core.quark import Quark  # type: ignore[import-not-found]
    from quark.core.struct.ruleobject import RuleObject  # type: ignore[import-not-found]

    buf = io.StringIO()
    crime_results: list[dict[str, Any]] = []

    rules_dir = _find_rules_dir()
    if rules_dir is None:
        return {
            "status": "unavailable",
            "error": "quark-rules not found",
            "fix": "Run 'freshquark' to download Quark Engine rules",
            "crime_results": [],
        }

    suppressed_partial_count = 0
    suppressed_partial_crimes: list[str] = []

    with contextlib.redirect_stdout(buf):
        data = Quark(str(apk_path))
        declared_perms: set[str] = set()
        try:
            apkinfo = getattr(data, "apkinfo", None)
            if apkinfo is not None:
                for p in getattr(apkinfo, "permissions", None) or []:
                    if p:
                        declared_perms.add(str(p))
        except Exception:
            pass
        qa = getattr(data, "quark_analysis", None)
        for rule_file in sorted(rules_dir.glob("*.json")):
            rule_checker = RuleObject(str(rule_file))
            cg_list = getattr(qa, "call_graph_analysis_list", None) or [] if qa is not None else []
            cg_start = len(cg_list)
            data.run(rule_checker)
            check_items = list(getattr(rule_checker, "check_item", None) or [])
            stages_passed = sum(1 for item in check_items if item)
            if stages_passed == 0:
                continue
            crime_name = str(getattr(rule_checker, "crime", "") or "")
            if stages_passed < 4:
                suppressed_partial_count += 1
                if crime_name and len(suppressed_partial_crimes) < 50:
                    suppressed_partial_crimes.append(f"{crime_name} ({stages_passed}/5 stages)")
                continue

            req_perms = _normalize_string_list(getattr(rule_checker, "permission", None))
            missing_req_perm = bool(req_perms) and bool(declared_perms) and any(
                p not in declared_perms for p in req_perms
            )
            confidence_pct = min(stages_passed * 20, 100)
            if missing_req_perm and confidence_pct > 60:
                confidence_pct = 60
            confidence = f"{confidence_pct}%"
            raw_score = getattr(rule_checker, "score", 0)
            try:
                score = float(raw_score)
            except Exception:
                score = 0.0
            api_list = getattr(rule_checker, "api", None) or []
            first_api = _normalize_api(api_list[0]) if len(api_list) >= 1 else None
            second_api = _normalize_api(api_list[1]) if len(api_list) >= 2 else None
            cg_info = _extract_call_graph_info(data, rule_checker, start_index=cg_start)
            crime_results.append(
                _normalize_crime(
                    {
                        "caller": cg_info["caller"],
                        "confidence": confidence,
                        "crime": crime_name,
                        "file": cg_info["file"],
                        "first_api": first_api,
                        "line": None,
                        "native_api": cg_info["api_calls"] or getattr(rule_checker, "native_api", None),
                        "permissions": req_perms,
                        "register": cg_info["register"],
                        "score": score,
                        "second_api": second_api,
                        "stages_passed": stages_passed,
                    }
                )
            )

    crime_results.sort(
        key=lambda item: (
            -item["score"],
            item["confidence"],
            item["crime"],
        )
    )
    return {
        "crime_results": crime_results,
        "status": "ok",
        "suppressed_partial_count": suppressed_partial_count,
        "suppressed_partial_crimes": suppressed_partial_crimes,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Quark Engine behavior analysis and emit deterministic JSON."
    )
    parser.add_argument("apk_path", help="Path to target APK file.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    try:
        import quark  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        emit_json(
            {
                "error": "quark-engine not installed",
                "fix": "pip install quark-engine",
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
