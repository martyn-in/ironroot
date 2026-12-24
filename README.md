# IronRoot

Static firmware security analysis platform for router images (`.bin` / `.img`).
Static analysis only — extracted firmware files are never executed or booted.

## Current Status
- **Stages 1–8 implemented and locally tested** (except Docker container build/run and optional `syft` CLI, which are not installed on this host):
  1. Upload (`.bin`, `.img`, `.gz`/`.img.gz`), SHA-256 hashing, SQLite scan tracking, and file inventory classification.
  2. Extraction: configured **fail-closed Docker-isolated default** (`IRONROOT_EXTRACTOR_MODE=docker`, image build/run not executed on this Dockerless host) vs explicit **unisolated development mode** (`IRONROOT_ALLOW_UNISOLATED_FALLBACK=1`, tested locally with pure-Python SquashFS v3/v4, JFFS2 LE/BE, CPIO, and gzip extraction).
  3. Concurrent security scanning via Python threads with per-module exception handling (shared-process threads do not provide OS-level memory/process isolation):
     - Secrets, weak crypto, and insecure configuration scanning (masked values, placeholder filtering).
     - Component inventory (optional `syft` implemented but untested locally; package metadata + binary version strings tested) and pre-seeded local SQLite CVE matching (NVD & CVE List, explicit `unknown` severity).
     - PyELFTools ELF analysis (ARM, MIPS, x64 tested; missing protections, insecure C functions, and startup script debug/shell service indicators — static config only, runtime state unverified) and custom YARA indicator rules.
     - Unsupervised Isolation Forest ML triage (review priority only, never a maliciousness verdict).
  4. Separate `severity`, `confidence`, and `priority` risk scoring with plain-language remediation and `P1` → `P4` sorting.
  5. Light glassmorphism React dashboard (upload, progress, isolation mode indicator, explicit `completed`/`partial`/`failed`/`unsupported` states, filterable findings, detail panel).
  6. Validation module (`GET /api/validation`): extraction success rate, true-positive count, precision `TP/(TP+FP)` (`"N/A"` when zero positives), controlled-benchmark FPR `FP/(FP+TN)` over explicitly labelled benign units (omitted on unlabelled operational scans), scan duration, and same-dataset/same-budget ML-vs-baseline triage comparison.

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
