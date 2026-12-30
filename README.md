<p align="center">
  <img src="frontend/public/ironroot-logo.png" alt="" width="88">
</p>
 
<h1 align="center">IronRoot</h1>

<p align="center">
  Review Linux-based embedded IoT firmware (routers, IP cameras, NVRs, smart plugs, hubs) before release without booting a device or running its programs.
</p>

<p align="center">
  <a href="https://ironroot-red.vercel.app/">Hosted demo</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#supported-files">Supported files</a> ·
  <a href="#reading-a-scan">Reading a scan</a> ·
  <a href="#tests-and-validation">Tests</a>
</p>

IronRoot unpacks a router update, inventories its files and runs five checks in parallel. The dashboard ranks findings from **P1 to P4**. Each finding links the affected file to supporting evidence, a suggested fix and steps to verify it.

**Why review the evidence?** A vendor can patch a library without changing its version number. IronRoot flags a version match for review so you can check the patch record before holding a release.

> [!IMPORTANT]
> Only review firmware you own or have permission to assess. Use local Docker extraction for private builds. The hosted demo uses Python extraction without Docker isolation and accepts direct images only.

## Quick start

These Bash commands use **Python 3.11+**, **Node.js 22.13+** with npm and a running **Docker** daemon.

**1. Install the dependencies and build the extractor.**

```bash
git clone https://github.com/martyn-in/ironroot.git
cd ironroot
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt
npm --prefix frontend ci
docker build -f docker/extractor.Dockerfile -t ironroot-extractor:latest .
```

**2. Start the API** in the same terminal.

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

**3. Start the dashboard** in a second terminal from the repository root.

```bash
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open the [dashboard](http://127.0.0.1:5173). Check [API health](http://127.0.0.1:8000/api/health) for `extractor_capabilities.docker_available`. If it’s `false`, check that Docker is running and that the image tag matches `ironroot-extractor:latest`.

<details>
<summary>Local development without Docker</summary>

Skip the Docker build and use this command in place of step 2. Only use trusted test images. If Docker is unavailable, the Python extractor runs directly on the host.

```bash
IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Archives still require Docker. If isolation is unavailable, IronRoot stops archive processing.

</details>

## Supported files

| Upload | Extensions | Where to use it |
| --- | --- | --- |
| Firmware / filesystem image | `.bin`, `.img`, `.dav`, `.trx`, `.chk`, `.rom`, `.fw`, `.upg`, `.cramfs`, `.ubi`, `.ubifs`, `.ext4`, `.ext3`, `.ext2`, `.sqsh`, `.squashfs`, `.jffs2`, `.cpio` | Local or hosted |
| Compressed firmware stream | `.gz`, `.bin.gz`, `.img.gz`, `.xz`, `.bin.xz`, `.img.xz`, `.bz2`, `.bin.bz2`, `.img.bz2`, `.lzma`, `.zst` | Local or hosted |
| Vendor archive | `.zip`, `.7z`, `.rar` (RAR4/5), `.tar.gz`, `.tgz` | Local with Docker |

IronRoot checks the contents as well as the file extension. If an archive contains several firmware images, select one to continue the same scan. Supported Linux flash/disk filesystems are **SquashFS v3/v4, JFFS2, CPIO, UBIFS (including UBI containers), CramFS, and ext2/ext3/ext4**, plus standard vendor wrappers (D-Link `SHRS`, Dahua `DH`-patched ZIP `.dav`, and Hikvision XOR `SWKH`/`HKWS` `.dav`). An accepted filename alone does not guarantee extraction.

> [!NOTE]
> **Out of scope (design decision):** RTOS and bare-metal microcontroller firmware (e.g., ESP32, STM32, Arduino-class devices) shipped as a single raw binary with no filesystem is intentionally out of scope. Those targets require a disassembly/decompilation pipeline (such as Ghidra or Capstone) rather than IronRoot's filesystem + ELF static analysis architecture.

## Reading a scan

Start in **Overview** to check whether the scan finished. Optionally tag an upload with a **device class** (`router`, `camera`, `smart-plug`, `hub`, or `other`) — this is purely informational and highlights relevant findings without ever skipping or hiding any check. Use **Charts** to see where findings came from, then **Findings** to inspect the evidence and verification checklist.

| Check | What to review |
| --- | --- |
| Secrets and configuration | Masked credentials (including MQTT broker, cloud/API keys, BLE/Zigbee/Matter pairing keys), weak crypto/TLS settings, default/disabled RTSP, Telnet, UART/ADB debug services, and unverified or HTTP OTA update configs |
| Components and CVEs | Version matches against local vulnerability records. Install Syft for an additional source of component data. |
| Binaries and startup scripts | Missing ELF protections, risky function references, packed/high-entropy ELF visibility warnings, and startup indicators for `telnetd`, `gdbserver`, `adbd`, `dropbear -B`, or `nc -l` |
| YARA rules | Files matching predefined patterns (including IoT credential and insecure OTA indicators) that need human review |
| ML triage | Unusual binaries ranked by Isolation Forest within the same image. The model skips images with fewer than five eligible binaries. |

**Severity** describes potential harm. **Confidence** reflects the strength of the evidence. **Priority** sets the review order. For example, a high-severity component match with medium confidence gets **P2**. Unscored vulnerabilities keep their `unknown` severity.

A **partial** scan keeps results from the checks that ran successfully. Check which ones failed. A **failed** or **unsupported** scan is inconclusive. Static analysis cannot prove a service is running, and neither a YARA match nor an ML outlier proves malicious behaviour.

## Tests and validation

From the repository root with the virtual environment active, run the tests and build the frontend.

```bash
python -m pytest backend/tests -v
npm --prefix frontend run build
```

[Validation results](http://127.0.0.1:8000/api/validation) separate local scan activity and archive statistics from a labelled synthetic benchmark. The benchmark reports extraction success, true positives, precision, scan duration and a false-positive rate limited to known benign test cases.

<details>
<summary>Example images and benchmark design</summary>

The project lists OpenWrt x86, OWASP IoTGoat x86 and `DVRF_v03.bin` as example images. The built-in benchmark uses three synthetic firmware fixtures. Its separate ML test compares the first two files selected from the same 20 programs by each ranking method.

</details>

<details>
<summary>Configuration, API and code map</summary>

- [Settings](backend/config.py) read environment variables at startup. See [the configuration example](.env.example) for extraction limits, timeouts and Docker settings. Export overrides before starting the API.
- [Interactive API docs](http://127.0.0.1:8000/docs) list the scan, image selection, inventory and findings endpoints.
- [Dashboard](frontend/src/components/Dashboard.jsx) uses React and Vite. The [FastAPI app](backend/main.py) coordinates requests and stores scan records in SQLite.
- [Pipeline](backend/pipeline.py) handles archive selection, extraction and inventory. The five [scanners](backend/scanners/) share a process and run in separate threads. Docker isolates the extraction step.
- [Risk scoring](backend/scanners/risk_scoring.py) defines review priorities, remediation checklists and verification steps. [Validation](backend/validation.py) defines the benchmark and its metrics.

</details>

## Demo Readiness & Known Static-Analysis Limitations

- **Choose one demo environment & pre-warm Docker:** Local Docker mode runs hardened container extraction (`--network=none`, `--cap-drop=ALL`, `--read-only`, UID `10001`). Pre-warm before a timed demo with `docker run --rm --entrypoint id ironroot-extractor:latest` and run one throwaway scan. The hosted Vercel demo uses the pure-Python fallback instead of Docker; pick one environment for your demo rather than switching live.
- **Extraction-layer provenance paths:** Paths such as `lzma_0xa0/lzma_0x89f6b4/cpio_0x0/...` record which compression/filesystem layer each file was recovered from — that is provenance, not duplication.
- **Supported vs unsupported filesystems:** Extraction covers SquashFS v3/v4, JFFS2, CPIO, UBIFS (and UBI volume containers), CramFS, ext2/ext3/ext4, gzip/LZMA/XZ/BZ2/Zstd streams, and standard vendor wrappers (D-Link `SHRS`, Dahua/Hikvision `.dav`). **F2FS** is explicitly detected and reported as unsupported rather than mislabeled as encrypted. RTOS/bare-metal MCU binaries without a filesystem (ESP32, STM32, Arduino) are intentionally out of scope (require Ghidra/Capstone disassembly).
- **ML triage baseline & determinism:** Unsupervised Isolation Forest uses a fixed `random_state=42` for deterministic scoring and skips images with fewer than 5 eligible binaries (explained explicitly in the dashboard ML tab).
- **Packed binaries & obfuscated secrets:** High-entropy or UPX-marked ELF binaries are flagged as low-confidence manual-review indicators noting reduced static string/symbol visibility. Pattern-based secret checks target plaintext credentials, tokens, and PEM keys — they do **not** claim to catch XOR-, base64-, or custom-encoded secrets.
- **Untrusted firmware defenses:** Extraction enforces cumulative byte/file/depth limits, compression-ratio guards, `O_NOFOLLOW`, path-traversal rejection, non-executable `0o644` permissions, and device/FIFO/socket stripping.

