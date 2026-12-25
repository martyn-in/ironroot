import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  fetchFindings,
  fetchHealth,
  fetchScan,
  fetchValidationMetrics,
  selectFirmwareCandidate,
  uploadFirmware,
} from "../api.js";

/* -------------------------------------------------------------------------- */
/* Deep Teal & Sand Tokens + Distinct Severity Palette                        */
/* Brand:    Primary #003441 | Container #0F4C5C | Tint #CFE3EB | #F9F9FA     */
/* Severity: Critical #E8A5A0/#FBEAE8 | High #F0B88A/#FDF0E3 |                */
/*           Medium   #0F4C5C/#CFE3EB | Low/Unknown #94A3B8/#F1F5F9           */
/* -------------------------------------------------------------------------- */

const ALLOWED_EXT = [".img.gz", ".bin.gz", ".tar.gz", ".tgz", ".bin", ".img", ".gz", ".rar", ".zip", ".7z"];
const ARCHIVE_EXT = [".tar.gz", ".tgz", ".rar", ".zip", ".7z"];

const TERMINAL_STATUSES = new Set(["completed", "partial", "failed", "unsupported"]);
const PAUSE_POLL_STATUSES = new Set([...TERMINAL_STATUSES, "awaiting_firmware_selection"]);
const RESULTS_STATUSES = new Set(["completed", "partial"]);

const PIPELINE_STAGES = [
  "Upload",
  "Validate",
  "Archive",
  "Extract",
  "Inventory",
  "Scan",
  "Risk",
  "Complete",
];

const MODULE_TABS = [
  { id: "all", label: "All", categories: null },
  { id: "secrets", label: "Secrets", categories: ["secrets"] },
  { id: "config", label: "Config", categories: ["insecure_config"] },
  { id: "cve", label: "CVE", categories: ["component_cve"] },
  { id: "binary", label: "Binary", categories: ["binary_analysis"] },
  { id: "yara", label: "YARA", categories: ["yara_pattern"] },
  { id: "ml", label: "ML Triage", categories: ["ml_anomaly"] },
];

const STAGE_MAP = {
  secrets: "Secrets",
  insecure_config: "Config",
  component_cve: "CVE",
  binary_analysis: "Binary",
  yara_pattern: "YARA",
  ml_anomaly: "ML",
};
const STAGE_ORDER = ["Secrets", "Config", "CVE", "Binary", "YARA", "ML"];

const SEVERITY_COLORS = {
  critical: "#E8A5A0",
  high: "#F0B88A",
  medium: "#0F4C5C",
  low: "#94A3B8",
  unknown: "#94A3B8",
};

const SEVERITY_BADGE_CLASS = {
  critical: "bg-[#FBEAE8] text-[#8C3B35]",
  high: "bg-[#FDF0E3] text-[#8A4E1F]",
  medium: "bg-[#CFE3EB] text-[#003441]",
  low: "bg-[#F1F5F9] text-[#475569]",
  unknown: "bg-[#F1F5F9] text-[#475569]",
};

const SEVERITY_ROWS = [
  { key: "critical", label: "Critical", color: "#E8A5A0", bg: "bg-[#FBEAE8]" },
  { key: "high", label: "High", color: "#F0B88A", bg: "bg-[#FDF0E3]" },
  { key: "medium", label: "Medium", color: "#0F4C5C", bg: "bg-[#CFE3EB]" },
  { key: "low", label: "Low", color: "#94A3B8", bg: "bg-[#F1F5F9]" },
  { key: "unknown", label: "Unknown", color: "#94A3B8", bg: "bg-[#F1F5F9]" },
];

const STATUS_DISPLAY = {
  queued: { label: "Queued", pill: "bg-[#F1F5F9] text-[#475569]", dot: "bg-[#94A3B8]" },
  validating: { label: "Validating", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  archive_preprocessing: { label: "Extracting Archive", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  firmware_discovery: { label: "Discovering Firmware", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  awaiting_firmware_selection: { label: "Select Firmware", pill: "bg-[#FDF0E3] text-[#8A4E1F]", dot: "bg-[#F0B88A]" },
  extracting: { label: "Extracting", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  inventorying: { label: "Inventorying", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  scanning: { label: "Scanning", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  risk_scoring: { label: "Risk Scoring", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  completed: { label: "Complete", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C]" },
  partial: { label: "Partial", pill: "bg-[#FDF0E3] text-[#8A4E1F]", dot: "bg-[#F0B88A]" },
  unsupported: { label: "Unsupported", pill: "bg-[#F1F5F9] text-[#475569]", dot: "bg-[#94A3B8]" },
  failed: { label: "Failed", pill: "bg-[#FBEAE8] text-[#8C3B35]", dot: "bg-[#E8A5A0]" },
};

const REACTION_OPTIONS = [
  { id: "happy", emoji: "😊", label: "Looks great" },
  { id: "neutral", emoji: "😐", label: "Okay" },
  { id: "concerned", emoji: "😟", label: "Needs work" },
  { id: "party", emoji: "🎉", label: "Ship it" },
];

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

function isAllowedFile(file) {
  if (!file || !file.name) return false;
  const low = file.name.toLowerCase();
  return ALLOWED_EXT.some((ext) => low.endsWith(ext));
}

function isArchiveFile(file) {
  if (!file || !file.name) return false;
  const low = file.name.toLowerCase();
  return ARCHIVE_EXT.some((ext) => low.endsWith(ext));
}

function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatRate(val) {
  if (val === "N/A" || val === null || val === undefined) return "N/A";
  return `${(Number(val) * 100).toFixed(1)}%`;
}

function formatDuration(sec) {
  if (sec === null || sec === undefined) return "—";
  const num = Number(sec);
  if (num < 60) return `${num.toFixed(2)}s`;
  const mins = Math.floor(num / 60);
  const rem = Math.round(num % 60);
  return `${mins} min ${rem} sec`;
}

function formatTimestamp(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return String(iso);
  }
}

function completedStageDots(scan) {
  if (!scan) return 0;
  if (scan.status === "completed") return 8;
  if (scan.status === "partial") return 7;
  const p = Number(scan.progress || 0);
  return Math.max(1, Math.min(8, Math.round((p / 100) * 8)));
}

function useCountUp(target, durationMs = 600) {
  const [value, setValue] = useState(0);
  useEffect(() => {
    const safeTarget = Number.isFinite(target) ? target : 0;
    let rafId;
    const start = performance.now();
    function step(now) {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      setValue(safeTarget * eased);
      if (t < 1) rafId = requestAnimationFrame(step);
    }
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [target, durationMs]);
  return value;
}

function CountUp({ value, decimals = 0, suffix = "" }) {
  const animated = useCountUp(value, 600);
  const rounded = decimals === 0 ? Math.round(animated) : Number(animated.toFixed(decimals));
  return (
    <>
      {rounded.toLocaleString()}
      {suffix}
    </>
  );
}

function AnimatedBarShape(props) {
  const { x = 0, y = 0, width = 0, height = 0, fill, index = 0, radius = 0 } = props;
  if (!height || height <= 0) return null;
  const r = Array.isArray(radius) ? radius[0] : radius;
  return (
    <motion.rect
      x={x}
      width={width}
      fill={fill}
      rx={r}
      ry={r}
      initial={{ y: y + height, height: 0 }}
      animate={{ y, height }}
      transition={{ duration: 0.45, delay: index * 0.04, ease: [0.22, 1, 0.36, 1] }}
    />
  );
}

function SectionHeading({ number, title, subtitle }) {
  return (
    <div className="mb-3.5">
      <h2 className="text-base font-bold tracking-tight text-[#003441]">
        {number}. {title}
      </h2>
      <p className="mt-0.5 text-xs text-[#0F4C5C]/75">{subtitle}</p>
    </div>
  );
}

function CheckDot({ checked }) {
  return (
    <span
      className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full transition-colors ${
        checked ? "bg-[#003441] text-white" : "bg-white ring-1 ring-[#0F4C5C]/40"
      }`}
    >
      <AnimatePresence>
        {checked && (
          <motion.svg
            key="chk"
            viewBox="0 0 16 16"
            className="h-2.5 w-2.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
          >
            <motion.path
              d="M3.5 8.5L6.5 11.5L12.5 4.5"
              initial={{ pathLength: 0 }}
              animate={{ pathLength: 1 }}
              transition={{ duration: 0.25, ease: "easeOut" }}
            />
          </motion.svg>
        )}
      </AnimatePresence>
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Concentric Severity Rings SVG                                              */
/* -------------------------------------------------------------------------- */

function ConcentricSeverityRings({ counts, activeSeverity, onToggleSeverity }) {
  const [hoveredKey, setHoveredKey] = useState(null);
  const lowUnknown = (counts.low || 0) + (counts.unknown || 0);
  const total = (counts.critical || 0) + (counts.high || 0) + (counts.medium || 0) + lowUnknown;

  const rings = [
    { key: "low_unknown", filterKey: "unknown", label: "Low / Unknown", count: lowUnknown, color: "#94A3B8", track: "#F1F5F9", radius: 92, stroke: 16 },
    { key: "medium", filterKey: "medium", label: "Medium", count: counts.medium || 0, color: "#0F4C5C", track: "#CFE3EB", radius: 71, stroke: 16 },
    { key: "high", filterKey: "high", label: "High", count: counts.high || 0, color: "#F0B88A", track: "#FDF0E3", radius: 50, stroke: 16 },
    { key: "critical", filterKey: "critical", label: "Critical", count: counts.critical || 0, color: "#E8A5A0", track: "#FBEAE8", radius: 29, stroke: 16 },
  ];

  const isRingActive = (ring) => {
    if (!activeSeverity) return true;
    if (ring.key === "low_unknown") return activeSeverity === "low" || activeSeverity === "unknown";
    return activeSeverity === ring.key;
  };

  const centerValue = activeSeverity ? counts[activeSeverity] || 0 : total;
  const centerLabel = activeSeverity
    ? `${activeSeverity.charAt(0).toUpperCase()}${activeSeverity.slice(1)}`
    : "Total";

  return (
    <div className="flex h-full flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
      <div>
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold tracking-tight text-[#003441]">
            Severity breakdown
          </h3>
          {activeSeverity && (
            <button
              type="button"
              onClick={() => onToggleSeverity(null)}
              className="rounded-xl bg-[#CFE3EB]/60 px-2.5 py-1 text-[11px] font-semibold text-[#003441] transition hover:bg-[#CFE3EB]"
            >
              Reset
            </button>
          )}
        </div>
        <p className="mt-1 text-xs text-[#0F4C5C]/75">Click any ring to filter findings</p>
      </div>

      <div className="relative mx-auto my-5 flex w-full max-w-[230px] items-center justify-center">
        <svg viewBox="0 0 220 220" className="h-auto w-full overflow-visible">
          {rings.map((ring) => {
            const active = isRingActive(ring);
            const selected = activeSeverity !== null && active;
            const hovered = hoveredKey === ring.key;
            const ratio =
              total > 0 ? Math.max(ring.count > 0 ? 0.14 : 0.03, ring.count / total) : 0;
            const circumference = 2 * Math.PI * ring.radius;
            const dashOffset = circumference * (1 - Math.min(1, ratio + (ring.count > 0 ? 0.12 : 0)));

            return (
              <motion.g
                key={ring.key}
                style={{ transformOrigin: "110px 110px", cursor: "pointer" }}
                animate={{ scale: selected ? 1.04 : hovered ? 1.05 : 1, opacity: active ? 1 : 0.4 }}
                transition={{ duration: activeSeverity ? 0.2 : 0.15, ease: "easeOut" }}
                onMouseEnter={() => setHoveredKey(ring.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() => onToggleSeverity(ring.filterKey)}
              >
                <circle cx="110" cy="110" r={ring.radius} fill="none" stroke={ring.track} strokeWidth={ring.stroke} />
                <motion.circle
                  cx="110"
                  cy="110"
                  r={ring.radius}
                  fill="none"
                  stroke={ring.color}
                  strokeWidth={ring.stroke}
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  initial={{ strokeDashoffset: circumference }}
                  animate={{ strokeDashoffset: ring.count > 0 ? dashOffset : circumference * 0.98 }}
                  transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
                  transform="rotate(-90 110 110)"
                  style={{ filter: hovered || selected ? `drop-shadow(0 0 8px ${ring.color}88)` : "none" }}
                />
              </motion.g>
            );
          })}
          <g style={{ pointerEvents: "none" }}>
            <circle cx="110" cy="110" r="18" fill="#FFFFFF" />
            <text x="110" y="112" textAnchor="middle" dominantBaseline="central" className="fill-[#003441] text-[15px] font-bold tabular-nums">
              {centerValue}
            </text>
          </g>
        </svg>
      </div>

      <div className="space-y-1.5">
        <div className="mb-2 text-center text-[11px] font-medium text-[#0F4C5C]/70">
          Showing {centerLabel.toLowerCase()} findings
        </div>
        {rings.slice().reverse().map((ring) => {
          const active = isRingActive(ring);
          return (
            <button
              key={ring.key}
              type="button"
              onClick={() => onToggleSeverity(ring.filterKey)}
              className={`flex w-full items-center justify-between rounded-xl px-2.5 py-1.5 text-left text-xs transition ${
                activeSeverity && active ? "bg-[#CFE3EB]/60 font-semibold text-[#003441]" : "text-[#0F4C5C] hover:bg-[#CFE3EB]/35"
              }`}
              style={{ opacity: active ? 1 : 0.45 }}
            >
              <span className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: ring.color }} />
                {ring.label}
              </span>
              <span className="font-semibold text-[#003441] tabular-nums">{ring.count}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Upload Card (Live Backend)                                                 */
/* -------------------------------------------------------------------------- */

function UploadCard({ onUpload, isSubmitting, uploadStage, health }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [deviceInfo, setDeviceInfo] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState("");

  const caps = health?.extractor_capabilities;

  function pickFile(file) {
    if (!file) return;
    if (!isAllowedFile(file)) {
      setError("Supported formats: .bin, .img, .gz, .img.gz (firmware) and .rar, .zip, .7z, .tar.gz, .tgz (isolated archives).");
      setSelectedFile(null);
      return;
    }
    if (file.size === 0) {
      setError("Selected file is empty.");
      setSelectedFile(null);
      return;
    }
    setError("");
    setSelectedFile(file);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!selectedFile) {
      setError("Please select a firmware image or supported archive file.");
      return;
    }
    setError("");
    try {
      await onUpload(selectedFile, deviceInfo);
    } catch (err) {
      setError(err.message || "Upload failed.");
    }
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="mx-auto max-w-3xl rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)] sm:p-8"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-bold tracking-tight text-[#003441]">
            Upload Firmware or Archive
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-[#0F4C5C]/80">
            Static analysis only — IronRoot hashes, extracts, inventories, and scans router firmware
            without ever executing or booting extracted code.
          </p>
        </div>
        {caps && (
          <span className="rounded-full bg-[#CFE3EB] px-3 py-1 text-[11px] font-semibold text-[#003441]">
            {caps.docker_available ? "Docker Isolated" : caps.allow_unisolated_fallback ? "Dev Fallback (Raw Only)" : "Docker Required"}
          </span>
        )}
      </div>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          pickFile(e.dataTransfer?.files?.[0]);
        }}
        onClick={() => inputRef.current?.click()}
        className={`mt-5 cursor-pointer rounded-2xl border-2 border-dashed p-8 text-center transition ${
          dragActive
            ? "border-[#0F4C5C] bg-[#CFE3EB]/45"
            : "border-[#CFE3EB] bg-[#F9F9FA] hover:border-[#0F4C5C]/60 hover:bg-[#CFE3EB]/20"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".bin,.img,.gz,.rar,.zip,.7z,.tgz,.tar.gz"
          className="hidden"
          onChange={(e) => pickFile(e.target.files?.[0])}
        />

        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-[#003441] text-white">
          <svg className="h-6 w-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 16V4m0 0l-4 4m4-4l4 4" />
            <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
          </svg>
        </div>

        {selectedFile ? (
          <div className="space-y-1">
            <div className="inline-flex max-w-full items-center gap-2 rounded-full bg-[#CFE3EB] px-3.5 py-1 font-mono text-xs font-semibold text-[#003441]">
              <span className="truncate">{selectedFile.name}</span>
            </div>
            <p className="text-xs text-[#0F4C5C]/80 tabular-nums">
              {formatBytes(selectedFile.size)}
              {isArchiveFile(selectedFile)
                ? " · Archive (requires Docker-isolated preprocessing)"
                : " · Firmware image"}{" "}
              — click to change
            </p>
          </div>
        ) : (
          <div>
            <p className="text-sm font-semibold text-[#003441]">
              Drop a firmware image or archive here, or click to browse
            </p>
            <div className="mt-3 flex flex-wrap justify-center gap-1.5">
              {[".bin", ".img", ".gz", ".img.gz", ".rar", ".zip", ".7z", ".tar.gz", ".tgz"].map((ext) => (
                <span
                  key={ext}
                  className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                    ARCHIVE_EXT.includes(ext)
                      ? "bg-[#CFE3EB] text-[#003441]"
                      : "bg-white text-[#0F4C5C] ring-1 ring-[#CFE3EB]"
                  }`}
                >
                  {ext}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="mt-5">
        <label htmlFor="device-info" className="block text-xs font-semibold text-[#003441]">
          Device notes <span className="font-normal text-[#0F4C5C]/65">(optional)</span>
        </label>
        <input
          id="device-info"
          type="text"
          maxLength={200}
          value={deviceInfo}
          onChange={(e) => setDeviceInfo(e.target.value)}
          placeholder="e.g., OpenWrt x86 squashfs-combined or DVRF v0.3 MIPS"
          className="mt-1.5 w-full rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3.5 py-2 text-xs text-[#003441] placeholder-[#0F4C5C]/45 outline-none transition focus:border-[#0F4C5C]"
        />
      </div>

      {isSubmitting && uploadStage && (
        <div className="mt-4 flex items-center gap-2 rounded-xl bg-[#CFE3EB]/60 px-3.5 py-2 text-xs font-semibold text-[#003441]">
          <span className="h-2 w-2 animate-pulse rounded-full bg-[#0F4C5C]" />
          <span>{uploadStage}</span>
        </div>
      )}

      {error && (
        <div className="mt-4 rounded-xl bg-[#FBEAE8] px-3.5 py-2.5 text-xs font-semibold text-[#8C3B35]">
          {error}
        </div>
      )}

      <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
        <span className="text-[11px] text-[#0F4C5C]/75">
          Files &gt; 3.5 MB upload in encrypted 3 MiB chunks automatically
        </span>
        <button
          type="submit"
          disabled={isSubmitting || !selectedFile}
          className="rounded-xl bg-[#003441] px-5 py-2 text-xs font-semibold text-white transition hover:bg-[#0F4C5C] disabled:bg-[#CFE3EB] disabled:text-[#0F4C5C]"
        >
          {isSubmitting ? uploadStage || "Uploading..." : "Start Static Scan"}
        </button>
      </div>
    </form>
  );
}

/* -------------------------------------------------------------------------- */
/* Firmware Candidate Selector (Archives with >1 valid candidate)             */
/* -------------------------------------------------------------------------- */

function CandidateSelector({ candidates, onSelectCandidate, isSubmitting }) {
  const [chosenId, setChosenId] = useState("");
  const [error, setError] = useState("");

  async function handleConfirm() {
    if (!chosenId) {
      setError("Select one firmware image to analyze.");
      return;
    }
    setError("");
    try {
      await onSelectCandidate(chosenId);
    } catch (err) {
      setError(err.message || "Failed to select firmware candidate.");
    }
  }

  return (
    <div className="mt-5 rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-[#003441]">Select Firmware Candidate</h3>
          <p className="mt-1 text-xs text-[#0F4C5C]/80">
            Multiple valid router firmware images were discovered inside the uploaded archive.
            Choose one explicitly to continue static analysis.
          </p>
        </div>
        <span className="rounded-full bg-[#FDF0E3] px-3 py-1 font-mono text-xs font-semibold text-[#8A4E1F] tabular-nums">
          {candidates.length} candidates
        </span>
      </div>

      <div className="mt-4 space-y-2.5">
        {candidates.map((cand) => {
          const isChosen = chosenId === cand.candidate_id;
          return (
            <label
              key={cand.candidate_id}
              className={`flex cursor-pointer items-start gap-3 rounded-2xl border p-4 transition ${
                isChosen
                  ? "border-[#003441] bg-[#CFE3EB]/30"
                  : "border-[#CFE3EB] bg-[#F9F9FA] hover:bg-[#CFE3EB]/20"
              }`}
            >
              <input
                type="radio"
                name="fw-candidate"
                value={cand.candidate_id}
                checked={isChosen}
                onChange={() => setChosenId(cand.candidate_id)}
                className="mt-1 h-4 w-4 accent-[#003441]"
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="break-all font-mono text-xs font-bold text-[#003441]">
                    {cand.filename}
                  </span>
                  <span className="rounded-full bg-[#CFE3EB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#003441]">
                    {cand.detected_format}
                  </span>
                  <span className="rounded-full bg-white px-2 py-0.5 font-mono text-[10px] text-[#0F4C5C] ring-1 ring-[#CFE3EB] tabular-nums">
                    {formatBytes(cand.file_size)}
                  </span>
                </div>
                <p className="break-all font-mono text-[11px] text-[#0F4C5C]">Path: {cand.relative_path}</p>
                <p className="break-all font-mono text-[10px] text-[#0F4C5C]/75">SHA-256: {cand.sha256}</p>
              </div>
            </label>
          );
        })}
      </div>

      {error && (
        <div className="mt-4 rounded-xl bg-[#FBEAE8] px-3.5 py-2 text-xs font-semibold text-[#8C3B35]">
          {error}
        </div>
      )}

      <div className="mt-5 flex justify-end">
        <button
          type="button"
          onClick={handleConfirm}
          disabled={!chosenId || isSubmitting}
          className="rounded-xl bg-[#003441] px-5 py-2 text-xs font-semibold text-white transition hover:bg-[#0F4C5C] disabled:bg-[#CFE3EB] disabled:text-[#0F4C5C]"
        >
          {isSubmitting ? "Starting Analysis..." : "Analyze Selected Firmware"}
        </button>
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Validation & Evaluation Metrics Panel (Mandatory PS Metrics)               */
/* -------------------------------------------------------------------------- */

function ValidationPanel({ validation, loading, error, onRefresh }) {
  const bench = validation?.benchmark;
  const op = validation?.operational;
  const ml = bench?.ml_validation;
  const am = op?.archive_metrics;
  const archs = bench?.architectures_verified || [];

  return (
    <section className="mt-8">
      <div className="mb-3.5 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-base font-bold tracking-tight text-[#003441]">
            3. Validation &amp; Evaluation Metrics
          </h2>
          <p className="mt-0.5 text-xs text-[#0F4C5C]/75">
            Four mandatory metrics (synthetic labelled benchmark kept separate from live operational telemetry).
          </p>
        </div>
        <div className="flex items-center gap-2">
          {bench?.executed_at && (
            <span className="hidden rounded-full bg-[#CFE3EB]/60 px-2.5 py-1 text-[10px] font-medium text-[#003441] sm:inline-flex">
              Benchmark run: {formatTimestamp(bench.executed_at)}
            </span>
          )}
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="rounded-xl bg-[#CFE3EB]/70 px-3.5 py-1.5 text-xs font-semibold text-[#003441] transition hover:bg-[#CFE3EB] disabled:opacity-50"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {error && (
        <div className="mb-4 rounded-xl bg-[#FBEAE8] px-4 py-2.5 text-xs font-semibold text-[#8C3B35]">
          {error}
        </div>
      )}

      {/* 4 Mandatory PS Metrics + Supplementary Precision */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[11px] font-medium text-[#0F4C5C]/75">Extraction Success Rate</div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? formatRate(bench.extraction_success_rate) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {bench ? `Benchmark: ${bench.extraction_succeeded}/${bench.extraction_attempted}` : "—"}
            {op ? ` · Live: ${formatRate(op.extraction_success_rate)}` : ""}
          </div>
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[11px] font-medium text-[#0F4C5C]/75">True-Positive Count</div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? bench.true_positive_count : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {bench ? `FP: ${bench.false_positive_count} · TN: ${bench.controlled_true_negatives}` : "—"}
          </div>
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[11px] font-medium text-[#0F4C5C]/75">False-Positive Rate</div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? formatRate(bench.controlled_fpr) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {bench ? `FP/(FP+TN) · ${bench.controlled_benign_units} benign units` : "Labelled only"}
          </div>
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[11px] font-medium text-[#0F4C5C]/75">Scan Duration</div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? `${bench.scan_duration_seconds}s` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {op?.duration_stats?.average_seconds !== null && op?.duration_stats?.average_seconds !== undefined
              ? `Live avg: ${op.duration_stats.average_seconds}s`
              : "Synthetic benchmark"}
          </div>
        </div>

        <div className="col-span-2 rounded-2xl bg-[#003441] p-4 text-white lg:col-span-1">
          <div className="text-[11px] font-medium text-[#CFE3EB]">Precision (Supporting)</div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums">
            {bench ? formatRate(bench.precision) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#CFE3EB]/85">
            TP / (TP + FP){archs.length ? ` · ${archs.join("/")}` : ""}
          </div>
        </div>
      </div>

      {/* Separate Archive Preprocessing Operational Telemetry */}
      {am && am.archive_attempted > 0 && (
        <div className="mt-4 rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[#003441]">
              Archive Preprocessing Operational Telemetry
            </h3>
            <span className="text-[11px] text-[#0F4C5C]/70">
              Separate from vulnerability detection metrics
            </span>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
              <div className="text-[10px] font-medium text-[#0F4C5C]/75">Archive Extraction Rate</div>
              <div className="mt-1 font-mono text-base font-bold text-[#003441] tabular-nums">
                {formatRate(am.archive_extraction_success_rate)}
              </div>
              <div className="text-[10px] text-[#0F4C5C]/70">{am.archive_completed}/{am.archive_attempted} completed</div>
            </div>
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
              <div className="text-[10px] font-medium text-[#0F4C5C]/75">Firmware Discovery Rate</div>
              <div className="mt-1 font-mono text-base font-bold text-[#003441] tabular-nums">
                {formatRate(am.firmware_discovery_success_rate)}
              </div>
              <div className="text-[10px] text-[#0F4C5C]/70">{am.firmware_discovery_succeeded}/{am.firmware_discovery_attempted} with candidates</div>
            </div>
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
              <div className="text-[10px] font-medium text-[#0F4C5C]/75">Security Rejections</div>
              <div className="mt-1 font-mono text-base font-bold text-[#8C3B35] tabular-nums">
                {am.archive_security_rejected}
              </div>
              <div className="text-[10px] text-[#0F4C5C]/70">Unsupported: {am.archive_unsupported} · Failed: {am.archive_failed}</div>
            </div>
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
              <div className="text-[10px] font-medium text-[#0F4C5C]/75">Avg Preprocess Time</div>
              <div className="mt-1 font-mono text-base font-bold text-[#003441] tabular-nums">
                {am.preprocessing_duration_stats?.average_seconds != null
                  ? `${am.preprocessing_duration_stats.average_seconds}s`
                  : "N/A"}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Separate ML Diagnostic Comparison */}
      {ml?.comparison && (
        <div className="mt-4 rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-[#003441]">
              ML Diagnostics — Same-Dataset / Same-Budget Comparison
            </h3>
            <span className="font-mono text-[11px] text-[#0F4C5C]/75 tabular-nums">
              {ml.dataset.total_binaries} binaries ({ml.dataset.labeled_outliers} outliers) · Budget k={ml.dataset.review_budget_k}
            </span>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { key: "ml_isolation_forest", label: "Isolation Forest (ML)", highlight: true },
              { key: "baseline_file_size", label: "Size-Only Baseline", highlight: false },
              { key: "baseline_alphabetical", label: "Alphabetical Baseline", highlight: false },
              { key: "baseline_random_expected", label: "Random Baseline (Exp.)", highlight: false },
            ].map(({ key, label, highlight }) => {
              const row = ml.comparison[key];
              if (!row) return null;
              return (
                <div
                  key={key}
                  className={`rounded-xl p-3 text-xs ${
                    highlight ? "bg-[#CFE3EB]/45 ring-1 ring-[#0F4C5C]/30" : "bg-[#F9F9FA] ring-1 ring-[#CFE3EB]/70"
                  }`}
                >
                  <div className="font-semibold text-[#003441]">{label}</div>
                  <div className="mt-1 flex flex-wrap gap-x-2.5 font-mono text-[11px] text-[#0F4C5C] tabular-nums">
                    <span>Rec@k: <strong className="text-[#003441]">{formatRate(row.recall_at_k)}</strong></span>
                    <span>Prec@k: <strong className="text-[#003441]">{formatRate(row.precision_at_k)}</strong></span>
                    <span>FPR@k: <strong className="text-[#003441]">{formatRate(row.controlled_fpr_at_k)}</strong></span>
                  </div>
                </div>
              );
            })}
          </div>
          {ml.ml_limitations && (
            <p className="mt-3 text-[11px] leading-relaxed text-[#0F4C5C]/75">
              <strong>Limitations:</strong> {ml.ml_limitations}
            </p>
          )}
        </div>
      )}

      {bench?.methodology_note && (
        <p className="mt-3 text-[11px] leading-relaxed text-[#0F4C5C]/70">
          {bench.methodology_note}
        </p>
      )}
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Main Live Dashboard Component                                              */
/* -------------------------------------------------------------------------- */

export default function Dashboard() {
  const [health, setHealth] = useState(null);
  const [connError, setConnError] = useState("");
  const [validation, setValidation] = useState(null);
  const [valLoading, setValLoading] = useState(false);
  const [valError, setValError] = useState("");

  const [scan, setScan] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isSelecting, setIsSelecting] = useState(false);
  const [uploadStage, setUploadStage] = useState("");
  const [findings, setFindings] = useState([]);
  const [inlineFindings, setInlineFindings] = useState(null);
  const [pollError, setPollError] = useState("");

  const [activeTab, setActiveTab] = useState("all");
  const [activeSeverity, setActiveSeverity] = useState(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedFindingId, setExpandedFindingId] = useState(null);
  const [checkedSteps, setCheckedSteps] = useState({});
  const [reaction, setReaction] = useState(null);

  const findingsSectionRef = useRef(null);

  const loadBootstrap = useCallback(async () => {
    setValLoading(true);
    setValError("");
    setConnError("");
    try {
      const [h, v] = await Promise.all([fetchHealth(), fetchValidationMetrics()]);
      setHealth(h);
      setValidation(v);
    } catch (err) {
      const msg = err.message || "Unable to reach the IronRoot backend API.";
      setConnError(msg);
      setValError(msg);
    } finally {
      setValLoading(false);
    }
  }, []);

  const loadValidation = useCallback(async () => {
    setValLoading(true);
    setValError("");
    try {
      const v = await fetchValidationMetrics();
      setValidation(v);
      setConnError("");
    } catch (err) {
      setValError(err.message || "Error loading validation metrics.");
    } finally {
      setValLoading(false);
    }
  }, []);

  useEffect(() => {
    loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (scan && TERMINAL_STATUSES.has(scan.status)) {
      loadValidation();
    }
  }, [scan?.scan_id, scan?.status, loadValidation]);

  // Poll non-terminal scans every 1s.
  useEffect(() => {
    if (!scan || PAUSE_POLL_STATUSES.has(scan.status)) return undefined;
    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const updated = await fetchScan(scan.scan_id);
        if (!cancelled) {
          setScan(updated);
          setPollError("");
        }
      } catch (err) {
        if (!cancelled) setPollError(err.message || "Error polling scan status.");
      }
    }, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [scan?.scan_id, scan?.status]);

  // Load findings once scan reaches completed or partial.
  useEffect(() => {
    if (!scan || !RESULTS_STATUSES.has(scan.status)) return undefined;
    if (inlineFindings !== null) {
      setFindings(inlineFindings);
      return undefined;
    }
    let cancelled = false;
    fetchFindings(scan.scan_id)
      .then((data) => {
        if (!cancelled) setFindings(data.findings || []);
      })
      .catch((err) => {
        if (!cancelled) setPollError(err.message || "Error loading findings.");
      });
    return () => {
      cancelled = true;
    };
  }, [scan?.scan_id, scan?.status, inlineFindings]);

  async function handleUpload(file, deviceInfo) {
    setIsUploading(true);
    setUploadStage("Preparing upload...");
    setPollError("");
    setFindings([]);
    setInlineFindings(null);
    setExpandedFindingId(null);
    setCheckedSteps({});
    setActiveTab("all");
    setActiveSeverity(null);
    setStatusFilter("");
    setSearchQuery("");
    try {
      const created = await uploadFirmware(file, deviceInfo, (msg) => setUploadStage(msg));
      setScan(created);
      if (Array.isArray(created.findings)) {
        setInlineFindings(created.findings);
        setFindings(created.findings);
      }
    } finally {
      setIsUploading(false);
      setUploadStage("");
    }
  }

  async function handleSelectCandidate(candidateId) {
    if (!scan) return;
    setIsSelecting(true);
    setPollError("");
    try {
      const updated = await selectFirmwareCandidate(scan.scan_id, candidateId);
      setScan(updated);
      if (Array.isArray(updated.findings)) {
        setInlineFindings(updated.findings);
        setFindings(updated.findings);
      }
    } finally {
      setIsSelecting(false);
    }
  }

  function handleReset() {
    setScan(null);
    setFindings([]);
    setInlineFindings(null);
    setExpandedFindingId(null);
    setCheckedSteps({});
    setPollError("");
    setActiveTab("all");
    setActiveSeverity(null);
    setStatusFilter("");
    setSearchQuery("");
  }

  const severityCounts = useMemo(() => {
    if (scan?.severity_summary && RESULTS_STATUSES.has(scan.status)) {
      return scan.severity_summary;
    }
    return { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  }, [scan]);

  const stageChartData = useMemo(() => {
    const map = {};
    for (const st of STAGE_ORDER) {
      map[st] = { stage: st, critical: 0, high: 0, medium: 0, low_unknown: 0 };
    }
    for (const f of findings) {
      const st = STAGE_MAP[f.category];
      if (!st) continue;
      if (f.severity === "critical") map[st].critical += 1;
      else if (f.severity === "high") map[st].high += 1;
      else if (f.severity === "medium") map[st].medium += 1;
      else map[st].low_unknown += 1;
    }
    return STAGE_ORDER.map((st) => map[st]);
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const tabDef = MODULE_TABS.find((t) => t.id === activeTab);
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (tabDef?.categories && !tabDef.categories.includes(f.category)) return false;
      if (activeSeverity && f.severity !== activeSeverity) return false;
      if (statusFilter && f.status !== statusFilter) return false;
      if (q) {
        const hay = `${f.finding_id} ${f.category} ${f.severity} ${f.confidence} ${f.priority} ${f.evidence} ${f.remediation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, activeTab, activeSeverity, statusFilter, searchQuery]);

  const topPriorityLabel = useMemo(() => {
    const counts = { P1: 0, P2: 0, P3: 0, P4: 0 };
    for (const f of findings) {
      const key = String(f.priority || "").slice(0, 2);
      if (key in counts) counts[key] += 1;
    }
    for (const p of ["P1", "P2", "P3", "P4"]) {
      if (counts[p] > 0) return `${p} — ${counts[p]} findings`;
    }
    return "0 findings";
  }, [findings]);

  const precisionNum =
    typeof validation?.benchmark?.precision === "number"
      ? Math.round(validation.benchmark.precision * 100)
      : null;

  const precisionData = useMemo(
    () =>
      precisionNum !== null
        ? [
            { name: "Precision", value: precisionNum },
            { name: "Gap", value: 100 - precisionNum },
          ]
        : [
            { name: "Precision", value: 0 },
            { name: "Gap", value: 100 },
          ],
    [precisionNum]
  );

  const stDisplay = STATUS_DISPLAY[scan?.status] || STATUS_DISPLAY.queued;
  const totalFindings =
    RESULTS_STATUSES.has(scan?.status)
      ? (severityCounts.critical || 0) +
        (severityCounts.high || 0) +
        (severityCounts.medium || 0) +
        (severityCounts.low || 0) +
        (severityCounts.unknown || 0)
      : null;

  function toggleChecklistStep(findingId, idx) {
    const key = `${findingId}:${idx}`;
    setCheckedSteps((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  return (
    <div className="min-h-screen bg-[#F9F9FA] text-[#003441]">
      <div className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6 lg:px-8">
        {/* Top Bar */}
        <header className="mb-7 flex flex-wrap items-center justify-between gap-4 border-b border-[#CFE3EB] pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#003441] text-white">
              <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2.5l7.5 3.2v5.8c0 4.6-3.2 8.7-7.5 10-4.3-1.3-7.5-5.4-7.5-10V5.7L12 2.5z" />
                <rect x="9" y="9" width="6" height="6" rx="1" />
              </svg>
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-[#003441]">IronRoot</h1>
              <p className="text-xs text-[#0F4C5C]/75">Static firmware security analysis</p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {scan && (
              <button
                type="button"
                onClick={handleReset}
                className="rounded-xl bg-[#CFE3EB]/70 px-3.5 py-2 text-xs font-semibold text-[#003441] transition hover:bg-[#CFE3EB]"
              >
                New Scan
              </button>
            )}
            <span className="inline-flex items-center gap-2 rounded-full bg-[#CFE3EB] px-4 py-2 text-xs font-semibold text-[#003441]">
              <motion.span
                className="h-2 w-2 rounded-full bg-[#0F4C5C]"
                animate={{ opacity: [1, 0.45, 1], scale: [1, 1.15, 1] }}
                transition={{ duration: 2, repeat: Infinity, ease: "easeInOut" }}
              />
              Safe Static Mode
            </span>
          </div>
        </header>

        {/* Backend Connection Error */}
        {connError && (
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-[#FBEAE8] px-5 py-3.5 text-xs text-[#8C3B35]">
            <span>
              <strong>Backend connectivity issue:</strong> {connError}
            </span>
            <button
              type="button"
              onClick={loadBootstrap}
              className="rounded-xl bg-[#003441] px-3 py-1.5 font-semibold text-white hover:bg-[#0F4C5C]"
            >
              Retry Connection
            </button>
          </div>
        )}

        {/* Section 1: Upload (when no active scan) OR 6 Live Scan Overview Tiles */}
        {!scan ? (
          <section>
            <SectionHeading
              number="1"
              title="Upload & Extract"
              subtitle="Submit router firmware (.bin, .img, .gz, .img.gz) or vendor archives (.rar, .zip, .7z, .tar.gz, .tgz) for static analysis."
            />
            <UploadCard
              onUpload={handleUpload}
              isSubmitting={isUploading}
              uploadStage={uploadStage}
              health={health}
            />
          </section>
        ) : (
          <>
            <SectionHeading
              number="1"
              title="Scan Overview"
              subtitle={scan.stage_message}
            />

            <section className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
              {/* 1. Scan Status */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <div>
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-medium text-[#0F4C5C]/75">Scan status</span>
                    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${stDisplay.pill}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${stDisplay.dot}`} />
                      {stDisplay.label}
                    </span>
                  </div>
                  <div className="mt-2 truncate font-mono text-sm font-semibold text-[#003441]" title={scan.filename}>
                    {scan.filename}
                  </div>
                  <div className="mt-1 truncate font-mono text-[10px] text-[#0F4C5C]/70" title={scan.sha256}>
                    {scan.sha256.slice(0, 16)}…
                  </div>
                </div>
                <div className="mt-3 flex gap-2">
                  {RESULTS_STATUSES.has(scan.status) && (
                    <button
                      type="button"
                      onClick={() => findingsSectionRef.current?.scrollIntoView({ behavior: "smooth" })}
                      className="flex-1 rounded-xl bg-[#003441] px-2 py-1.5 text-[11px] font-semibold text-white hover:bg-[#0F4C5C]"
                    >
                      View findings
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handleReset}
                    className="rounded-xl bg-[#CFE3EB]/65 px-2.5 py-1.5 text-[11px] font-semibold text-[#003441] hover:bg-[#CFE3EB]"
                  >
                    New
                  </button>
                </div>
              </div>

              {/* 2. Inventory */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <span className="text-[11px] font-medium text-[#0F4C5C]/75">Inventory</span>
                <div className="my-2">
                  <div className="text-2xl font-bold text-[#003441] tabular-nums">
                    <CountUp value={scan.inventory_summary?.total ?? 0} />
                  </div>
                  <div className="text-xs text-[#0F4C5C]/75">files inventoried</div>
                </div>
                <div className="text-[11px] text-[#0F4C5C]/80 tabular-nums">
                  {scan.inventory_summary?.binary ?? 0} bin · {scan.inventory_summary?.config_text ?? 0} cfg · {scan.inventory_summary?.library ?? 0} lib
                </div>
              </div>

              {/* 3. Isolation & Engine */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <span className="text-[11px] font-medium text-[#0F4C5C]/75">Execution safety</span>
                <div className="my-2 flex h-10 w-10 items-center justify-center rounded-2xl bg-[#003441] text-white">
                  <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                    <rect x="4" y="11" width="16" height="10" rx="2" />
                    <path d="M8 11V7a4 4 0 018 0v4" />
                  </svg>
                </div>
                <div>
                  <div className="text-xs font-semibold text-[#003441]">
                    {scan.isolation_mode === "docker_isolated" || scan.archive_metadata?.isolation_mode === "docker_isolated"
                      ? "Docker Isolated"
                      : scan.isolation_mode?.startsWith("unisolated_")
                      ? "Unisolated Dev Mode"
                      : "Pending Isolation"}
                  </div>
                  <div className="truncate font-mono text-[10px] text-[#0F4C5C]/75">
                    {scan.extractor_engine || "Static only"}
                  </div>
                </div>
              </div>

              {/* 4. Duration + 8-stage dot strip */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <span className="text-[11px] font-medium text-[#0F4C5C]/75">Scan duration</span>
                <div className="my-2 text-lg font-bold text-[#003441] tabular-nums">
                  {scan.duration_seconds != null ? formatDuration(scan.duration_seconds) : `${scan.progress}%`}
                </div>
                <div>
                  <div className="flex items-center gap-1">
                    {PIPELINE_STAGES.map((st, idx) => (
                      <span
                        key={st}
                        title={st}
                        className={`h-2.5 flex-1 rounded-full ${
                          idx < completedStageDots(scan) ? "bg-[#003441]" : "bg-[#CFE3EB]"
                        }`}
                      />
                    ))}
                  </div>
                  <div className="mt-1.5 text-[10px] text-[#0F4C5C]/75 tabular-nums">
                    {scan.progress}% pipeline progress
                  </div>
                </div>
              </div>

              {/* 5. Precision Donut (Dark Primary card) */}
              <motion.div
                whileHover={{ scale: 1.05, boxShadow: "0 12px 28px rgba(0,52,65,0.22)" }}
                transition={{ duration: 0.15, ease: "easeOut" }}
                className="flex flex-col items-center justify-center rounded-2xl bg-[#003441] p-4 text-white"
              >
                <div className="relative h-[86px] w-[86px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={precisionData}
                        dataKey="value"
                        innerRadius={30}
                        outerRadius={40}
                        startAngle={90}
                        endAngle={-270}
                        stroke="none"
                      >
                        <Cell fill="#CFE3EB" />
                        <Cell fill="#0F4C5C" />
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-lg font-bold tabular-nums">
                    {precisionNum !== null ? `${precisionNum}%` : "N/A"}
                  </div>
                </div>
                <div className="mt-1 text-[10px] font-medium text-[#CFE3EB]">Benchmark Precision</div>
              </motion.div>

              {/* 6. Findings count (hidden/masked on failed/unsupported) */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <span className="text-[11px] font-medium text-[#0F4C5C]/75">Findings</span>
                <div className="my-2 text-2xl font-bold text-[#003441] tabular-nums">
                  {totalFindings !== null ? <CountUp value={totalFindings} /> : "—"}
                </div>
                <div className="text-[11px] text-[#0F4C5C]/75">
                  {totalFindings !== null
                    ? `${severityCounts.critical || 0} crit · ${severityCounts.high || 0} high`
                    : "Unavailable for this status"}
                </div>
              </div>
            </section>

            {pollError && (
              <div className="mt-4 rounded-xl bg-[#FBEAE8] px-4 py-2.5 text-xs font-semibold text-[#8C3B35]">
                {pollError}
              </div>
            )}

            {/* Archive & Selected Firmware Metadata */}
            {scan.archive_metadata && (
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 text-xs shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-[#003441]">Archive Metadata</span>
                    <div className="flex gap-1.5">
                      <span className="rounded-full bg-[#CFE3EB] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#003441]">
                        {scan.archive_metadata.detected_format}
                      </span>
                      {scan.archive_metadata.security_rejected && (
                        <span className="rounded-full bg-[#FBEAE8] px-2 py-0.5 text-[10px] font-semibold text-[#8C3B35]">
                          Security Rejection
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-1 text-[11px] text-[#0F4C5C]">
                    <span>Compressed: <strong className="text-[#003441]">{formatBytes(scan.archive_metadata.compressed_size)}</strong></span>
                    <span>Extracted: <strong className="text-[#003441]">{formatBytes(scan.archive_metadata.actual_extracted_size)}</strong></span>
                    <span>Entries: <strong className="text-[#003441]">{scan.archive_metadata.entries_count ?? "—"}</strong></span>
                    <span>Candidates: <strong className="text-[#003441]">{scan.archive_metadata.candidate_count ?? "—"}</strong></span>
                  </div>
                  <div className="mt-1.5 break-all font-mono text-[10px] text-[#0F4C5C]/75">
                    Archive SHA-256: {scan.archive_metadata.archive_sha256}
                  </div>
                </div>

                {scan.firmware_metadata && (
                  <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 text-xs shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold text-[#003441]">Selected Firmware</span>
                      <span className="rounded-full bg-[#CFE3EB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#003441]">
                        {scan.firmware_metadata.detected_format}
                      </span>
                    </div>
                    <div className="mt-2 space-y-1 text-[11px] text-[#0F4C5C]">
                      <div className="break-all">File: <strong className="font-mono text-[#003441]">{scan.firmware_metadata.filename}</strong> ({formatBytes(scan.firmware_metadata.file_size)})</div>
                      {scan.firmware_metadata.relative_archive_path && (
                        <div className="break-all font-mono text-[10px]">Path: {scan.firmware_metadata.relative_archive_path}</div>
                      )}
                      <div className="break-all font-mono text-[10px] text-[#0F4C5C]/75">SHA-256: {scan.firmware_metadata.sha256}</div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Explicit States: awaiting_firmware_selection | unsupported | failed | partial | completed */}
            {scan.status === "awaiting_firmware_selection" && (
              <CandidateSelector
                candidates={scan.firmware_candidates || []}
                onSelectCandidate={handleSelectCandidate}
                isSubmitting={isSelecting}
              />
            )}

            {scan.status === "unsupported" && (
              <div className="mt-5 rounded-2xl border border-[#CFE3EB] bg-[#F1F5F9] p-6 text-center">
                <h3 className="text-base font-bold text-[#003441]">Unsupported Format</h3>
                <p className="mt-1.5 text-xs text-[#0F4C5C]">
                  {scan.error_message ||
                    "No supported router filesystem or firmware image was found. An unsupported scan never indicates zero vulnerabilities."}
                </p>
              </div>
            )}

            {scan.status === "failed" && (
              <div className="mt-5 rounded-2xl border border-[#E8A5A0] bg-[#FBEAE8] p-6">
                <h3 className="text-base font-bold text-[#8C3B35]">Assessment Failed</h3>
                <p className="mt-1 text-xs text-[#8C3B35]">
                  Finding counts are hidden because the assessment did not complete. A failed scan
                  never indicates zero vulnerabilities.
                </p>
                {scan.error_message && (
                  <p className="mt-2 rounded-xl bg-white/75 px-3 py-2 font-mono text-[11px] text-[#8C3B35]">
                    {scan.error_message}
                  </p>
                )}
                {scan.failed_stages?.length > 0 && (
                  <ul className="mt-3 list-disc space-y-1 pl-5 font-mono text-[11px] text-[#8C3B35]">
                    {scan.failed_stages.map((st) => (
                      <li key={st}>{st}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {RESULTS_STATUSES.has(scan.status) && (
              <div className="mt-8">
                <SectionHeading
                  number="2"
                  title="Findings & Triage"
                  subtitle="Filter by severity ring, scanner module, or verification status. Every finding keeps severity, confidence, and priority separate."
                />

                {scan.status === "partial" && scan.failed_stages?.length > 0 && (
                  <div className="mb-4 rounded-2xl border border-[#F0B88A] bg-[#FDF0E3] px-4 py-3 text-xs text-[#8A4E1F]">
                    <div className="font-bold">
                      Partial Results — {scan.failed_stages.length} scanner module(s) failed:
                    </div>
                    <ul className="mt-1 list-disc pl-5 font-mono text-[11px]">
                      {scan.failed_stages.map((st) => (
                        <li key={st}>{st}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  {/* Left: Concentric Rings */}
                  <aside className="lg:col-span-3">
                    <ConcentricSeverityRings
                      counts={severityCounts}
                      activeSeverity={activeSeverity}
                      onToggleSeverity={(s) => setActiveSeverity((prev) => (prev === s ? null : s))}
                    />
                  </aside>

                  {/* Center: Findings Manager */}
                  <main className="lg:col-span-7">
                    <div className="rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                      <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
                        <div>
                          <h3 className="text-[15px] font-semibold text-[#003441]">Findings manager</h3>
                          <p className="text-xs text-[#0F4C5C]/75">Live results from all completed static scanners</p>
                        </div>

                        <div className="flex flex-wrap gap-2">
                          <input
                            type="text"
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            placeholder="Search findings..."
                            className="w-full rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3 py-1.5 text-xs text-[#003441] placeholder-[#0F4C5C]/50 outline-none focus:border-[#0F4C5C] sm:w-44"
                          />
                          <select
                            aria-label="Filter verification status"
                            value={statusFilter}
                            onChange={(e) => setStatusFilter(e.target.value)}
                            className="rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-2.5 py-1.5 text-xs font-medium text-[#003441] outline-none"
                          >
                            <option value="">All statuses</option>
                            <option value="requires_review">Requires review</option>
                            <option value="verified">Verified</option>
                          </select>
                        </div>
                      </div>

                      {/* Module tabs */}
                      <div className="mt-4 flex gap-2 overflow-x-auto border-b border-[#CFE3EB] pb-2">
                        {MODULE_TABS.map((tab) => {
                          const isActive = activeTab === tab.id;
                          return (
                            <button
                              key={tab.id}
                              type="button"
                              onClick={() => setActiveTab(tab.id)}
                              className={`relative shrink-0 rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                                isActive ? "text-[#003441]" : "bg-[#CFE3EB]/40 text-[#0F4C5C] hover:bg-[#CFE3EB]/75"
                              }`}
                            >
                              {tab.label}
                              {isActive && (
                                <motion.span
                                  layoutId="liveActiveTabUnderline"
                                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                                  className="absolute inset-x-1 -bottom-[9px] h-0.5 rounded-full bg-[#0F4C5C]"
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>

                      {/* Chart + Severity List */}
                      <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-12">
                        <div className="rounded-2xl border border-[#CFE3EB]/80 bg-[#F9F9FA] p-4 md:col-span-8">
                          <div className="text-lg font-bold text-[#003441] tabular-nums">{topPriorityLabel}</div>
                          <div className="text-[11px] text-[#0F4C5C]/75">highest active priority bucket (severity × confidence)</div>
                          <div className="mt-3 h-[160px] w-full">
                            <ResponsiveContainer width="100%" height="100%">
                              <BarChart data={stageChartData} margin={{ top: 8, right: 4, left: -24, bottom: 0 }} barCategoryGap="24%">
                                <CartesianGrid stroke="#CFE3EB" strokeDasharray="3 3" vertical={false} />
                                <XAxis dataKey="stage" axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: "#0F4C5C" }} />
                                <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: "#0F4C5C" }} />
                                <Tooltip
                                  cursor={{ fill: "rgba(207,227,235,0.35)" }}
                                  contentStyle={{ borderRadius: "12px", border: "1px solid #CFE3EB", fontSize: "11px" }}
                                />
                                <Bar dataKey="critical" stackId="s" name="Critical" fill={SEVERITY_COLORS.critical} isAnimationActive={false} shape={<AnimatedBarShape />} />
                                <Bar dataKey="high" stackId="s" name="High" fill={SEVERITY_COLORS.high} isAnimationActive={false} shape={<AnimatedBarShape />} />
                                <Bar dataKey="medium" stackId="s" name="Medium" fill={SEVERITY_COLORS.medium} isAnimationActive={false} shape={<AnimatedBarShape />} />
                                <Bar dataKey="low_unknown" stackId="s" name="Low / Unknown" fill={SEVERITY_COLORS.low} radius={[6, 6, 0, 0]} isAnimationActive={false} shape={<AnimatedBarShape />} />
                              </BarChart>
                            </ResponsiveContainer>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB]/80 bg-[#F9F9FA] p-3 md:col-span-4">
                          <div className="px-2 py-1 text-[11px] font-semibold text-[#0F4C5C]">Filter severity</div>
                          <div className="space-y-1">
                            {SEVERITY_ROWS.map((row) => (
                              <button
                                key={row.key}
                                type="button"
                                onClick={() => setActiveSeverity((prev) => (prev === row.key ? null : row.key))}
                                className={`flex w-full items-center justify-between rounded-xl px-2.5 py-1.5 text-xs transition ${
                                  activeSeverity === row.key ? "border border-[#CFE3EB] bg-white font-semibold text-[#003441]" : "text-[#0F4C5C] hover:bg-[#CFE3EB]/45"
                                }`}
                              >
                                <span className="flex items-center gap-2">
                                  <span className={`flex h-4 w-4 items-center justify-center rounded-md ${row.bg}`}>
                                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: row.color }} />
                                  </span>
                                  {row.label}
                                </span>
                                <span className="font-semibold text-[#003441] tabular-nums">{severityCounts[row.key] || 0} ›</span>
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>

                      {/* Finding Cards */}
                      <div ref={findingsSectionRef} className="mt-6 scroll-mt-6">
                        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <h4 className="text-xs font-bold uppercase tracking-wider text-[#0F4C5C]">
                              {MODULE_TABS.find((t) => t.id === activeTab)?.label} Findings
                            </h4>
                            <span className="rounded-full bg-[#CFE3EB] px-2 py-0.5 text-[11px] font-semibold text-[#003441] tabular-nums">
                              {filteredFindings.length}
                            </span>
                          </div>
                          <span className="text-[11px] text-[#0F4C5C]/70">
                            Click View Evidence for checklist &amp; verification steps
                          </span>
                        </div>

                        <AnimatePresence mode="wait">
                          <motion.div
                            key={`${activeTab}-${activeSeverity || "all"}-${statusFilter}`}
                            initial={{ opacity: 0, y: 8 }}
                            animate={{ opacity: 1, y: 0 }}
                            exit={{ opacity: 0, y: -4 }}
                            transition={{ duration: 0.2, ease: "easeOut" }}
                          >
                            {filteredFindings.length === 0 ? (
                              <div className="rounded-2xl border border-[#CFE3EB] bg-[#F9F9FA] px-4 py-10 text-center text-xs text-[#0F4C5C]">
                                No findings matched the current filters.
                              </div>
                            ) : (
                              <div className="space-y-3">
                                {filteredFindings.slice(0, 100).map((f) => {
                                  const expanded = expandedFindingId === f.finding_id;
                                  return (
                                    <article
                                      key={f.finding_id}
                                      className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.03)]"
                                    >
                                      <div className="flex flex-wrap items-start justify-between gap-2">
                                        <div className="min-w-0 flex-1">
                                          <h5 className="truncate text-sm font-bold text-[#003441]">
                                            {f.finding_id} · {f.category}
                                          </h5>
                                          <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-[#0F4C5C]/85">
                                            {f.evidence}
                                          </p>
                                        </div>
                                        <span className="shrink-0 rounded-full bg-[#F9F9FA] px-2 py-0.5 text-[10px] font-medium text-[#0F4C5C] ring-1 ring-[#CFE3EB]">
                                          {f.status === "verified" ? "Verified" : "Requires review"}
                                        </span>
                                      </div>

                                      <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#0F4C5C]">
                                        <span>Priority: <strong className="font-mono text-[#003441]">{String(f.priority)}</strong></span>
                                        <span>Confidence: <strong className="capitalize text-[#003441]">{f.confidence}</strong></span>
                                      </div>

                                      <div className="mt-3.5 flex flex-wrap items-center gap-2.5">
                                        <button
                                          type="button"
                                          onClick={() => setExpandedFindingId(expanded ? null : f.finding_id)}
                                          className="rounded-xl bg-[#003441] px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-[#0F4C5C]"
                                        >
                                          {expanded ? "Hide Evidence" : "View Evidence"}
                                        </button>
                                        <span className={`inline-flex rounded-full px-2.5 py-1 text-[11px] font-semibold capitalize ${SEVERITY_BADGE_CLASS[f.severity] || SEVERITY_BADGE_CLASS.unknown}`}>
                                          {f.severity}
                                        </span>
                                      </div>

                                      <AnimatePresence>
                                        {expanded && (
                                          <motion.div
                                            initial={{ opacity: 0, height: 0 }}
                                            animate={{ opacity: 1, height: "auto" }}
                                            exit={{ opacity: 0, height: 0 }}
                                            transition={{ duration: 0.18 }}
                                            className="overflow-hidden"
                                          >
                                            <div className="mt-3.5 space-y-3 rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] p-4 text-xs">
                                              <div>
                                                <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">Sanitized Evidence</div>
                                                <div className="mt-1 break-all font-mono text-[11px] text-[#003441]">{f.evidence}</div>
                                              </div>

                                              {f.priority_reason && (
                                                <div>
                                                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">Priority Reasoning</div>
                                                  <div className="mt-1 text-[11px] text-[#003441]">{f.priority_reason}</div>
                                                </div>
                                              )}

                                              <div>
                                                <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">Remediation Summary</div>
                                                <div className="mt-1 text-[11px] text-[#003441]">{f.remediation}</div>
                                              </div>

                                              {f.remediation_checklist?.length > 0 && (
                                                <div>
                                                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                                                    Developer Remediation Checklist
                                                  </div>
                                                  <ul className="mt-1.5 space-y-1.5">
                                                    {f.remediation_checklist.map((step, idx) => {
                                                      const done = Boolean(checkedSteps[`${f.finding_id}:${idx}`]);
                                                      return (
                                                        <li key={idx}>
                                                          <button
                                                            type="button"
                                                            onClick={() => toggleChecklistStep(f.finding_id, idx)}
                                                            className="flex w-full items-start gap-2 rounded-lg bg-white px-2.5 py-1.5 text-left text-[11px] ring-1 ring-[#CFE3EB]/70 transition hover:bg-[#CFE3EB]/20"
                                                          >
                                                            <CheckDot checked={done} />
                                                            <span className={done ? "text-[#0F4C5C]/50 line-through" : "text-[#003441]"}>
                                                              {step}
                                                            </span>
                                                          </button>
                                                        </li>
                                                      );
                                                    })}
                                                  </ul>
                                                </div>
                                              )}

                                              {f.verification_steps?.length > 0 && (
                                                <div>
                                                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                                                    How to Verify Fix
                                                  </div>
                                                  <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-[#0F4C5C]">
                                                    {f.verification_steps.map((v, idx) => (
                                                      <li key={idx}>{v}</li>
                                                    ))}
                                                  </ul>
                                                </div>
                                              )}
                                            </div>
                                          </motion.div>
                                        )}
                                      </AnimatePresence>
                                    </article>
                                  );
                                })}
                                {filteredFindings.length > 100 && (
                                  <p className="pt-1 text-center text-[11px] text-[#0F4C5C]/75">
                                    Showing first 100 of {filteredFindings.length} matching findings. Narrow filters to inspect more.
                                  </p>
                                )}
                              </div>
                            )}
                          </motion.div>
                        </AnimatePresence>
                      </div>
                    </div>
                  </main>

                  {/* Right: Quiet Summary */}
                  <aside className="lg:col-span-2">
                    <div className="flex h-full flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                      <div>
                        <h3 className="text-[15px] font-semibold text-[#003441]">Summary</h3>
                        <p className="mt-0.5 text-xs text-[#0F4C5C]/75">Benchmark &amp; scan figures</p>
                        <dl className="mt-5 space-y-4 text-xs">
                          <div className="flex items-baseline justify-between gap-2">
                            <dt className="text-[#0F4C5C]/80">Extraction rate</dt>
                            <dd className="font-bold text-[#003441] tabular-nums">
                              {validation?.benchmark ? formatRate(validation.benchmark.extraction_success_rate) : "—"}
                            </dd>
                          </div>
                          <div className="flex items-baseline justify-between gap-2">
                            <dt className="text-[#0F4C5C]/80">True positives</dt>
                            <dd className="font-bold text-[#003441] tabular-nums">
                              {validation?.benchmark?.true_positive_count ?? "—"}
                            </dd>
                          </div>
                          <div className="flex items-baseline justify-between gap-2">
                            <dt className="text-[#0F4C5C]/80">Benchmark FPR</dt>
                            <dd className="font-bold text-[#003441] tabular-nums">
                              {validation?.benchmark ? formatRate(validation.benchmark.controlled_fpr) : "—"}
                            </dd>
                          </div>
                          <div className="flex items-baseline justify-between gap-2">
                            <dt className="text-[#0F4C5C]/80">Open findings</dt>
                            <dd className="font-bold text-[#003441] tabular-nums">
                              {findings.filter((f) => f.status !== "verified").length}
                            </dd>
                          </div>
                        </dl>
                      </div>

                      <div className="mt-8 border-t border-[#CFE3EB] pt-5">
                        <p className="text-xs font-medium text-[#0F4C5C]">How does this build look?</p>
                        <div className="mt-3 grid grid-cols-4 gap-1.5">
                          {REACTION_OPTIONS.map((opt) => (
                            <motion.button
                              key={opt.id}
                              type="button"
                              title={opt.label}
                              whileTap={{ scale: 0.9 }}
                              onClick={() => setReaction(opt.id)}
                              className={`flex h-9 items-center justify-center rounded-xl text-base transition ${
                                reaction === opt.id
                                  ? "bg-[#003441]"
                                  : "bg-[#F9F9FA] ring-1 ring-[#CFE3EB] hover:bg-[#CFE3EB]/60"
                              }`}
                            >
                              {opt.emoji}
                            </motion.button>
                          ))}
                        </div>
                        {reaction && (
                          <p className="mt-2 text-[10px] text-[#0F4C5C]/70">Reaction noted locally.</p>
                        )}
                      </div>
                    </div>
                  </aside>
                </div>
              </div>
            )}
          </>
        )}

        {/* Section 3: Always-visible Mandatory PS Validation Metrics */}
        <ValidationPanel
          validation={validation}
          loading={valLoading}
          error={valError}
          onRefresh={loadValidation}
        />
      </div>
    </div>
  );
}
