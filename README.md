# IronRoot

Static firmware security analysis platform for router images and compressed vendor firmware archives.
Static analysis only — uploaded archives and extracted firmware files are never executed or booted.

## Supported Python & Environment
* **Python**: `>=3.11` (declared in [`pyproject.toml`](pyproject.toml)).
  * `compression.zstd` is built into Python 3.14+; `zstandard>=0.23.0` is automatically installed via environment marker on Python `<3.14` (and explicitly included in `requirements.txt` for Vercel/older runtimes).
* **Node.js**: `>=18` with npm (React 18, Vite 6, Tailwind CSS v4, Framer Motion, Recharts).
* **Docker** (recommended for isolated firmware & archive extraction; not required for raw firmware dev mode).

## Supported Upload Formats

| Format | Type | Handler / Backend | Isolation Policy |
|---|---|---|---|
| `.bin` | Raw firmware image | Binwalk / Pure-Python static (SquashFS v3/v4, JFFS2 LE/BE, CPIO) | Docker-isolated default (`IRONROOT_ALLOW_UNISOLATED_FALLBACK=1` dev opt-in) |
| `.img` | Firmware disk image | Binwalk / Pure-Python static | Docker-isolated default (dev opt-in) |
| `.gz`, `.img.gz` | Standalone gzip-compressed firmware | Bounded gzip + firmware extractor | Docker-isolated default (dev opt-in) |
| `.rar` | RAR4 and RAR5 archives | `rarfile` + `bsdtar` (`libarchive-tools`) / `unar` / `unrar` | **Docker-isolated required (fail-closed)** |
| `.zip` | ZIP archives | Python stdlib `zipfile` (streaming, never `extractall`) | **Docker-isolated required (fail-closed)** |
| `.7z` | 7-Zip archives | `py7zr` `WriterFactory` streaming (never `extractall`) | **Docker-isolated required (fail-closed)** |
| `.tar.gz`, `.tgz` | Gzip-compressed TAR archives | Python stdlib `tarfile` + bounded gzip reader | **Docker-isolated required (fail-closed)** |

Format detection uses **magic bytes and bounded structural checks**. Renamed archives (e.g., `.zip` renamed to `.bin`) are still routed through isolated archive preprocessing. Raw firmware images without a recognized filesystem magic at offset zero are accepted.

## Assessment Outcome & Failure Handling

| Successful Modules | Failed Modules | Scan Status | Behavior |
|---:|---:|---|---|
| 5 | 0 | `completed` | All findings prioritized and displayed |
| 1–4 | 1–4 | `partial` | Successful module findings preserved; failed modules listed explicitly |
| 0 | 5 | `failed` | Finding counts hidden (never shown as 0 vulnerabilities); failed module names & error shown |
| — | — | `unsupported` | Unsupported firmware/archive format or zero firmware candidates discovered |

## Structured Risk Scorecard & Developer Remediation Checklists
Every finding keeps three separate fields:
* `severity`: `critical | high | medium | low | unknown` (unscored CVEs stay `unknown`)
* `confidence`: `high | medium | low`
* `priority`: `P1 - Immediate | P2 - High | P3 - Medium | P4 - Low`
* `priority_reason`: explicit explanation (e.g. `High severity × High confidence → P2 - High`)
* `status`: `requires_review | verified` (indicators, version-only CVE matches, and ML anomalies always require review)
* `evidence`: sanitized supporting snippet (secrets masked)
* `remediation`: plain-language summary
* `remediation_checklist`: concrete, step-by-step developer actions
* `verification_steps`: concrete steps explaining how a developer verifies the fix

## Validation & Evaluation Metrics (`GET /api/validation`)
Four mandatory metrics (synthetic labelled benchmark kept strictly separate from live operational telemetry and archive operational metrics):
1. **Extraction Success Rate** (`succeeded / attempted`)
2. **True-Positive Flaw Discovery Count** (deduplicated per fixture)
3. **Controlled-Benchmark False-Positive Rate** (`FP / (FP + TN)` over explicitly labelled benign units; `"N/A"` when undefined)
4. **Scan Duration** (elapsed assessment time)

Plus supplementary **Precision (`TP / (TP + FP)`)**, cached benchmark `executed_at` timestamp, separate **Archive Preprocessing Operational Telemetry**, and same-dataset/same-budget **ML-vs-Baseline Comparison** with explicit limitations.

## Fresh-Clone Setup

```bash
git clone https://github.com/martyn-in/ironroot.git
cd ironroot

# Backend dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

# Frontend dependencies & production build
cd frontend
npm install
npm run build
cd ..

# Build hardened Docker extractor (on a Docker-enabled host)
docker build -f docker/extractor.Dockerfile -t ironroot-extractor:latest .
```

## Run Locally

```bash
# Backend — Production (fail-closed Docker isolation for firmware & archives)
PYTHONPATH=. python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Backend — Local dev without Docker (raw .bin/.img/.gz only; archives still fail closed)
PYTHONPATH=. IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Frontend dev server (in a second terminal)
cd frontend && npm run dev -- --host 127.0.0.1 --port 5173
```

## Run Tests

```bash
PYTHONPATH=. python3 -m pytest backend/tests -v
```

## Archive Security Limits & Environment Variables
Copy [`.env.example`](.env.example) to `.env` to configure `IRONROOT_EXTRACTOR_MODE`, `IRONROOT_ALLOW_UNISOLATED_FALLBACK`, and all archive security limits (`IRONROOT_MAX_ARCHIVE_SIZE_MB`, `IRONROOT_MAX_EXTRACTED_SIZE_MB`, `IRONROOT_MAX_SINGLE_FILE_SIZE_MB`, `IRONROOT_MAX_ARCHIVE_FILES`, `IRONROOT_MAX_ARCHIVE_DEPTH`, `IRONROOT_MAX_NESTED_ARCHIVE_DEPTH`, `IRONROOT_MAX_COMPRESSION_RATIO`, `IRONROOT_ARCHIVE_TIMEOUT_SECONDS`, `IRONROOT_ALLOW_NESTED_ARCHIVES`).

Both Docker extraction commands pass `--user <host-uid>:<host-gid>` (falling back to `10001:10001` only when invoked as root) to avoid Linux bind-mount permission failures while preserving non-root execution, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs`, `--pids-limit`, `--memory`, `--cpus`, `--ulimit`, and `:ro` firmware mounts.

## Demonstration Samples & Provenance
Authorized publicly available firmware samples used for validation:
* **OpenWrt x86 (`squashfs-combined-efi.img.gz`)** — Open-source router OS (GPL) used as a baseline test image.
* **IoTGoat-x86 (`IoTGoat-x86.img`)** — OWASP intentionally vulnerable firmware image for authorized security testing.
* **DVRF_v03.bin** — Damn Vulnerable Router Firmware (authorized educational MIPS router training image).

## Explicit Disclosures & Limitations
* **Binary analysis vs. full taint analysis**: IronRoot performs **static ELF metadata, security-mitigation, unsafe-API symbol, startup-script indicator, and custom YARA pattern checks** via PyELFTools and YARA — it does **not** perform full inter-procedural binary taint analysis.
* **Static analysis visibility**: Static configuration/startup checks cannot prove whether a service (e.g., `telnetd`) is actively listening at runtime.
* **Shared-process scanner concurrency**: Scanner modules run concurrently via Python threads with per-module exception handling; threads share process memory and do not provide OS-level process/memory isolation.
* **ML triage limitations**: Unsupervised Isolation Forest produces relative structural outlier **review priority** scores only — never maliciousness verdicts. Legitimately large or compressed vendor binaries may produce false alarms; images with `<5` binaries are skipped.
* **Docker & optional Syft status**: This development host does not have Docker or the optional `syft` CLI installed. Live Docker container build/run tests are marked `skipped` on Dockerless hosts and must be executed on a Docker-enabled host to verify container runtime behavior.
* **Hosted Vercel deployment**: Serverless functions cannot run Docker, so `.rar`/`.zip`/`.7z`/`.tar.gz`/`.tgz` uploads intentionally fail closed with `docker_isolation_unavailable` on Vercel while `.bin`/`.img`/`.gz`/`.img.gz` remain supported via chunked private Blob staging + pure-Python extraction.
