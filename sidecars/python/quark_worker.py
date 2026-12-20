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

    return {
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
    }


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

    with contextlib.redirect_stdout(buf):
        data = Quark(str(apk_path))
        for rule_file in sorted(rules_dir.glob("*.json")):
            rule_checker = RuleObject(str(rule_file))
            data.run(rule_checker)
            if rule_checker.check_item and any(rule_checker.check_item):
                raw_score = getattr(rule_checker, "score", 0)
                try:
                    score = float(raw_score)
                except Exception:
                    score = 0.0
                raw_confidence = getattr(rule_checker, "get_confidence", None)
                confidence = str(raw_confidence()) if callable(raw_confidence) else str(raw_confidence or "")
                api_list = getattr(rule_checker, "api", None) or []
                first_api = _normalize_api(api_list[0]) if len(api_list) >= 1 else None
                second_api = _normalize_api(api_list[1]) if len(api_list) >= 2 else None
                crime_results.append(
                    _normalize_crime(
                        {
                            "confidence": confidence,
                            "crime": getattr(rule_checker, "crime", ""),
                            "file": None,
                            "first_api": first_api,
                            "line": None,
                            "native_api": getattr(rule_checker, "native_api", None),
                            "permissions": getattr(rule_checker, "permission", None),
                            "register": [],
                            "score": score,
                            "second_api": second_api,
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
