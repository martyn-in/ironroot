#!/usr/bin/env bash
set -euo pipefail

export HOME=/tmp
export TMPDIR=/tmp

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <input_firmware> <output_dir>" >&2
  exit 2
fi

INPUT_FILE="$1"
OUTPUT_DIR="$2"

if [[ ! -f "$INPUT_FILE" ]]; then
  echo "Input firmware not found: $INPUT_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

TARGET_INPUT="$INPUT_FILE"
if [[ "$INPUT_FILE" == *.gz ]]; then
  gzip -dc "$INPUT_FILE" > "/tmp/input_decompressed.img"
  TARGET_INPUT="/tmp/input_decompressed.img"
fi

# Unwrap standard D-Link SHRS firmware containers statically before running Binwalk.
MAGIC_4="$(head -c 4 "$TARGET_INPUT" 2>/dev/null || true)"
if [[ "$MAGIC_4" == "SHRS" ]]; then
  if /opt/ironroot-venv/bin/python - "$TARGET_INPUT" "/tmp/input_shrs_unwrapped.bin" <<'PYEOF'
import sys
from pathlib import Path
from backend.config import get_settings
from backend.extractor import _unwrap_dlink_shrs

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
data = src.read_bytes()
max_out = min(max(64 * 1024 * 1024, 512 * 1024 * 1024), get_settings().max_extracted_bytes)
unwrapped = _unwrap_dlink_shrs(data, max_out)
if unwrapped:
    dst.write_bytes(unwrapped)
    raise SystemExit(0)
raise SystemExit(1)
PYEOF
  then
    TARGET_INPUT="/tmp/input_shrs_unwrapped.bin"
  fi
fi

# Run Binwalk recursive extraction without executing any firmware artifacts.
binwalk --extract --matryoshka --directory="$OUTPUT_DIR" "$TARGET_INPUT" || true

# Handle any remaining standalone filesystem images left un-extracted by Binwalk.
extract_leftovers() {
  local idx=0
  while IFS= read -r -d '' artifact; do
    idx=$((idx + 1))
    local dest="${OUTPUT_DIR}/_fallback_${idx}_$(basename "$artifact")"
    case "$artifact" in
      *.squashfs|*.sqsh)
        if command -v sasquatch >/dev/null 2>&1; then
          mkdir -p "$dest"
          sasquatch -f -d "$dest" "$artifact" >/dev/null 2>&1 || true
        elif command -v unsquashfs >/dev/null 2>&1; then
          mkdir -p "$dest"
          unsquashfs -no-xattrs -f -d "$dest" "$artifact" >/dev/null 2>&1 || true
        fi
        ;;
      *.jffs2)
        if command -v jefferson >/dev/null 2>&1; then
          mkdir -p "$dest"
          jefferson -d "$dest" "$artifact" >/dev/null 2>&1 || true
        fi
        ;;
      *.cpio)
        if command -v cpio >/dev/null 2>&1; then
          mkdir -p "$dest"
          (cd "$dest" && cpio -idm --no-absolute-filenames < "$artifact" >/dev/null 2>&1) || true
        fi
        ;;
      *.cramfs|*.ubi|*.ubifs|*.ext4|*.ext3|*.ext2)
        mkdir -p "$dest"
        /opt/ironroot-venv/bin/python - "$artifact" "$dest" <<'PYEOF' >/dev/null 2>&1 || true
import sys
from pathlib import Path
from backend.config import get_settings
from backend.extractor import PythonStaticExtractor

PythonStaticExtractor().extract(Path(sys.argv[1]), Path(sys.argv[2]), get_settings())
PYEOF
        ;;
    esac
  done < <(find "$OUTPUT_DIR" -maxdepth 4 -type f \( -name '*.squashfs' -o -name '*.sqsh' -o -name '*.jffs2' -o -name '*.cpio' -o -name '*.cramfs' -o -name '*.ubi' -o -name '*.ubifs' -o -name '*.ext4' -o -name '*.ext3' -o -name '*.ext2' \) -print0)
}

extract_leftovers

# Fallback inside the same hardened container when Binwalk yields zero regular files
# (e.g., nested LZMA-Alone kernel+CPIO images).
if [[ -z "$(find "$OUTPUT_DIR" -type f -print -quit 2>/dev/null || true)" ]]; then
  /opt/ironroot-venv/bin/python - "$TARGET_INPUT" "$OUTPUT_DIR" <<'PYEOF' || true
import sys
from pathlib import Path
from backend.config import get_settings
from backend.extractor import PythonStaticExtractor

PythonStaticExtractor().extract(Path(sys.argv[1]), Path(sys.argv[2]), get_settings())
PYEOF
fi

# Harden extracted tree: remove device nodes/FIFOs/sockets, strip all execute bits from files.
find "$OUTPUT_DIR" \( -type p -o -type s -o -type b -o -type c \) -delete 2>/dev/null || true
find "$OUTPUT_DIR" -type f -exec chmod 0644 {} + 2>/dev/null || true
find "$OUTPUT_DIR" -type d -exec chmod 0755 {} + 2>/dev/null || true
