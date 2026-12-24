#!/usr/bin/env bash
set -euo pipefail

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
    esac
  done < <(find "$OUTPUT_DIR" -maxdepth 4 -type f \( -name '*.squashfs' -o -name '*.sqsh' -o -name '*.jffs2' -o -name '*.cpio' \) -print0)
}

extract_leftovers

# Harden extracted tree: remove device nodes/FIFOs/sockets, strip all execute bits from files.
find "$OUTPUT_DIR" \( -type p -o -type s -o -type b -o -type c \) -delete 2>/dev/null || true
find "$OUTPUT_DIR" -type f -exec chmod 0644 {} + 2>/dev/null || true
find "$OUTPUT_DIR" -type d -exec chmod 0755 {} + 2>/dev/null || true
