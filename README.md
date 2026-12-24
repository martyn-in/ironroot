# IronRoot

Static firmware security analysis platform for router images (`.bin` / `.img`).
Static analysis only — extracted firmware files are never executed or booted.

## Current Status
- **Stages 1–8 implemented**:
  1. Upload (`.bin`, `.img`, `.gz`/`.img.gz`), SHA-256 hashing, SQLite scan tracking, isolated extraction (SquashFS v3/v4 incl. Broadcom `shsq` LZMA, JFFS2 LE/BE, CPIO, gzip), and inventory classification.
  2. Secrets, weak crypto, and insecure configuration scanning (masked values, placeholder filtering).
  3. Component inventory (Syft optional + package metadata + binary strings) and pre-seeded local SQLite CVE matching (NVD & CVE List, explicit `unknown` severity).
  4. PyELFTools ELF analysis (arch, missing protections, insecure C functions, startup debug listeners) and custom YARA indicator rules.
  5. Unsupervised Isolation Forest ML triage (review priority only, never a maliciousness verdict).
  6. Separate `severity`, `confidence`, and `priority` risk scoring with plain-language remediation and priority sorting.
  7. Light glassmorphism React dashboard (upload, progress, summary, filterable findings, detail).
  8. Validation module (`GET /api/validation`: extraction success rate, true-positive count, precision `TP/(TP+FP)` with `'N/A'` when `TP+FP == 0`, and scan duration).

## Architecture
- `docker/` — Hardened unprivileged Docker image for Binwalk + SquashFS/JFFS2/CPIO extraction (`--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, read-only firmware mount).
- `backend/` — Python + FastAPI API, SQLite persistence, extraction orchestrator, inventory classifier, and scanner modules.
  - **Fail-closed isolation default**: `IRONROOT_EXTRACTOR_MODE=docker` refuses unisolated host extraction when Docker is unavailable.
  - **Local dev opt-in**: set `IRONROOT_ALLOW_UNISOLATED_FALLBACK=1` to permit pure-Python static extraction (`SquashFS v3/v4`, `JFFS2 LE/BE`, `CPIO`, `gzip`) when Docker is absent. All writes use in-flight `O_NOFOLLOW` + `0o644` hardening.
- `frontend/` — React + Vite + Tailwind CSS light glassmorphism dashboard.

## Build the Isolated Docker Extractor
```bash
docker build -f docker/extractor.Dockerfile -t ironroot-extractor:latest .
```

## Run Backend
```bash
# Production (Docker isolation required, fail-closed)
uvicorn backend.main:app --reload --port 8000

# Local dev without Docker (explicit opt-in to pure-Python static fallback)
IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 uvicorn backend.main:app --reload --port 8000
```

## Run Frontend
```bash
cd frontend
npm install
npm run dev
```

## Run Tests
```bash
PYTHONPATH=. pytest -v backend/tests/
```
