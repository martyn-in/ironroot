"""Container-side CLI entrypoint for isolated archive preprocessing.

Invoked ONLY inside the hardened Docker extractor image via docker/preprocess_archive.sh.
Writes extracted files to <output_dir>/files and a JSON manifest to <output_dir>/manifest.json.
Never prints or records host filesystem paths.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from backend.archive_extractor import ArchiveError, preprocess_archive_in_process
from backend.config import get_archive_limits


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("Usage: python -m backend.archive_container_cli <input_archive> <output_dir>\n")
        return 2

    input_archive = Path(argv[1])
    output_dir = Path(argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "manifest.json"
    limits = get_archive_limits()

    try:
        result = preprocess_archive_in_process(
            input_archive,
            output_dir,
            limits,
            isolation_mode="docker_isolated",
        )
        payload = {
            "ok": True,
            "archive_format": result.archive_format,
            "actual_extracted_size": result.actual_extracted_size,
            "entries_count": result.entries_count,
            "duration_seconds": result.duration_seconds,
            "isolation_mode": "docker_isolated",
            "candidates": [asdict(c) for c in result.candidates],
            "warnings": result.warnings,
        }
        manifest_path.write_text(json.dumps(payload), encoding="utf-8")
        return 0
    except ArchiveError as exc:
        payload = {
            "ok": False,
            "failure_reason": exc.failure_reason,
            "is_security_rejection": exc.is_security_rejection,
            "message": exc.message,
        }
        manifest_path.write_text(json.dumps(payload), encoding="utf-8")
        sys.stderr.write(f"{exc.failure_reason}: {exc.message}\n")
        return 1
    except Exception as exc:
        payload = {
            "ok": False,
            "failure_reason": "container_internal_error",
            "is_security_rejection": False,
            "message": f"Unexpected archive preprocessor error: {type(exc).__name__}",
        }
        manifest_path.write_text(json.dumps(payload), encoding="utf-8")
        sys.stderr.write(f"container_internal_error: {type(exc).__name__}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
