#!/usr/bin/env bash
set -euo pipefail

export HOME=/tmp
export TMPDIR=/tmp

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <input_archive> <output_dir>" >&2
  exit 2
fi

INPUT_FILE="$1"
OUTPUT_DIR="$2"

if [[ ! -f "$INPUT_FILE" ]]; then
  echo "Input archive not found: $INPUT_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

set +e
/opt/ironroot-venv/bin/python -m backend.archive_container_cli "$INPUT_FILE" "$OUTPUT_DIR"
STATUS=$?
set -e

# Defense-in-depth hardening of extracted files directory without masking exit code.
if [[ -d "${OUTPUT_DIR}/files" ]]; then
  find "${OUTPUT_DIR}/files" \( -type p -o -type s -o -type b -o -type c -o -type l \) -delete 2>/dev/null || true
  find "${OUTPUT_DIR}/files" -type f -exec chmod 0644 {} + 2>/dev/null || true
  find "${OUTPUT_DIR}/files" -type d -exec chmod 0755 {} + 2>/dev/null || true
fi

exit "$STATUS"
