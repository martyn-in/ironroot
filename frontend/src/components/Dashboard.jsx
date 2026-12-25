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
/* Design Tokens — Deep Teal & Sand + Distinct Severity Palette               */
/* Brand:    Primary #003441 | Container #0F4C5C | Tint #CFE3EB | #F9F9FA     */
/* Severity: Critical #E8A5A0/#FBEAE8/#8C3B35 | High #F0B88A/#FDF0E3/#8A4E1F  */
/*           Medium   #0F4C5C/#CFE3EB/#003441 | Low/Unknown #94A3B8/#F1F5F9   */
/* -------------------------------------------------------------------------- */

const FIRMWARE_EXT = [".bin", ".img", ".gz", ".img.gz"];
const ARCHIVE_EXT = [".rar", ".zip", ".7z", ".tar.gz", ".tgz"];
const ALLOWED_EXT = [".img.gz", ".bin.gz", ".tar.gz", ".tgz", ".bin", ".img", ".gz", ".rar", ".zip", ".7z"];

const TERMINAL_STATUSES = new Set(["completed", "partial", "failed", "unsupported"]);
const PAUSE_POLL_STATUSES = new Set([...TERMINAL_STATUSES, "awaiting_firmware_selection"]);
const RESULTS_STATUSES = new Set(["completed", "partial"]);

const STEPPER_STAGES = [
  { id: "validate", label: "Validate", hint: "Hash & magic bytes" },
  { id: "extract", label: "Extract", hint: "Static filesystem" },
  { id: "inventory", label: "Inventory", hint: "Classify files" },
  { id: "scan", label: "Scan", hint: "5 modules" },
  { id: "report", label: "Risk & Report", hint: "Score & checklists" },
];

const MODULE_TABS = [
  { id: "all", label: "All Findings", categories: null },
  { id: "secrets", label: "Secrets", categories: ["secrets"] },
  { id: "config", label: "Config", categories: ["insecure_config"] },
  { id: "cve", label: "CVE", categories: ["component_cve"] },
  { id: "binary", label: "Binary", categories: ["binary_analysis"] },
  { id: "yara", label: "YARA", categories: ["yara_pattern"] },
  { id: "ml", label: "ML Triage", categories: ["ml_anomaly"] },
];

const CATEGORY_LABEL = {
  secrets: "Secrets",
  insecure_config: "Insecure Config",
  component_cve: "Component CVE",
  binary_analysis: "Binary Analysis",
  yara_pattern: "YARA Indicator",
  ml_anomaly: "ML Review Priority",
};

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

const SEVERITY_LEGEND = [
  { key: "critical", label: "Critical", color: "#E8A5A0", track: "#FBEAE8", desc: "Immediate exposure" },
  { key: "high", label: "High", color: "#F0B88A", track: "#FDF0E3", desc: "Serious weakness" },
  { key: "medium", label: "Medium", color: "#0F4C5C", track: "#CFE3EB", desc: "Defense-in-depth" },
  { key: "low", label: "Low", color: "#94A3B8", track: "#F1F5F9", desc: "Hardening note" },
  { key: "unknown", label: "Unknown", color: "#94A3B8", track: "#F1F5F9", desc: "Unscored / ML signal" },
];

const STATUS_DISPLAY = {
  queued: { label: "Queued", pill: "bg-[#F1F5F9] text-[#475569]", dot: "bg-[#94A3B8]" },
  validating: { label: "Validating", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  archive_preprocessing: { label: "Extracting Archive", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  firmware_discovery: { label: "Discovering Firmware", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  awaiting_firmware_selection: { label: "Awaiting Selection", pill: "bg-[#FDF0E3] text-[#8A4E1F]", dot: "bg-[#F0B88A]" },
  extracting: { label: "Extracting", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  inventorying: { label: "Inventorying", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  scanning: { label: "Scanning", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  risk_scoring: { label: "Risk Scoring", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C] animate-pulse" },
  completed: { label: "Complete", pill: "bg-[#CFE3EB] text-[#003441]", dot: "bg-[#0F4C5C]" },
  partial: { label: "Partial Results", pill: "bg-[#FDF0E3] text-[#8A4E1F]", dot: "bg-[#F0B88A]" },
  unsupported: { label: "Unsupported", pill: "bg-[#F1F5F9] text-[#475569]", dot: "bg-[#94A3B8]" },
  failed: { label: "Failed", pill: "bg-[#FBEAE8] text-[#8C3B35]", dot: "bg-[#E8A5A0]" },
};

const HOW_IT_WORKS_STEPS = [
  { num: "01", title: "Intake & SHA-256 Hashing", desc: "Validates extension & magic bytes; preserves original upload hash." },
  { num: "02", title: "Isolated Static Extraction", desc: "Unpacks SquashFS, JFFS2, CPIO, gzip, and vendor archives safely." },
  { num: "03", title: "File Inventory & Typing", desc: "Classifies binaries, configs, libraries, and web resources with hashes." },
  { num: "04", title: "5 Security Scanners", desc: "Secrets/Config, CVE DB, ELF/ARM/MIPS, YARA indicators & ML triage." },
  { num: "05", title: "Risk Scorecard & Checklists", desc: "Keeps severity, confidence & priority separate with fix verification." },
];

const REACTION_OPTIONS = [
  { id: "happy", emoji: "😊", label: "Looks great" },
  { id: "neutral", emoji: "😐", label: "Okay" },
  { id: "concerned", emoji: "😟", label: "Needs work" },
  { id: "party", emoji: "🎉", label: "Ship it" },
];

/* -------------------------------------------------------------------------- */
/* Helpers & Reusable Primitives                                              */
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

function getStepIndex(scan) {
  if (!scan) return 0;
  switch (scan.status) {
    case "queued":
    case "validating":
      return 0;
    case "archive_preprocessing":
    case "firmware_discovery":
    case "awaiting_firmware_selection":
    case "extracting":
      return 1;
    case "inventorying":
      return 2;
    case "scanning":
      return 3;
    case "risk_scoring":
    case "completed":
    case "partial":
      return 4;
    default:
      return 1;
  }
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

function CountUp({ value, suffix = "" }) {
  const animated = useCountUp(value, 600);
  return (
    <>
      {Math.round(animated).toLocaleString()}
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

function Eyebrow({ children }) {
  return (
    <div className="text-[11px] font-bold uppercase tracking-[0.12em] text-[#0F4C5C]">
      {children}
    </div>
  );
}

function CheckDot({ checked }) {
  return (
    <span
      className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full transition-colors ${
        checked ? "bg-[#003441] text-white" : "bg-white ring-1 ring-[#0F4C5C]/45"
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
            strokeWidth="2.6"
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

function CopyButton({ value, label = "Copy" }) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    if (!value || !navigator.clipboard) return;
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }).catch(() => {});
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="rounded-lg bg-[#CFE3EB]/70 px-2 py-0.5 text-[10px] font-semibold text-[#003441] transition hover:bg-[#CFE3EB]"
    >
      {copied ? "Copied" : label}
    </button>
  );
}

/* -------------------------------------------------------------------------- */
/* 5-Step Pipeline Stepper                                                    */
/* -------------------------------------------------------------------------- */

function PipelineStepper({ scan }) {
  const activeIdx = getStepIndex(scan);
  const isComplete = scan.status === "completed";
  const isPartial = scan.status === "partial";
  const isFailed = scan.status === "failed" || scan.status === "unsupported";

  return (
    <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-5">
      {STEPPER_STAGES.map((step, idx) => {
        const done = isComplete || isPartial || idx < activeIdx;
        const current = !isComplete && !isPartial && !isFailed && idx === activeIdx;
        const failedHere = isFailed && idx === activeIdx;

        return (
          <div
            key={step.id}
            className={`flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs transition ${
              failedHere
                ? "bg-[#FBEAE8] text-[#8C3B35]"
                : current
                ? "bg-[#CFE3EB]/65 text-[#003441] ring-1 ring-[#0F4C5C]/40"
                : done
                ? "bg-[#F9F9FA] text-[#003441] ring-1 ring-[#CFE3EB]"
                : "bg-[#F9F9FA]/60 text-[#0F4C5C]/50"
            }`}
          >
            <span
              className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                failedHere
                  ? "bg-[#E8A5A0] text-[#8C3B35]"
                  : current
                  ? "bg-[#0F4C5C] text-white"
                  : done
                  ? "bg-[#003441] text-white"
                  : "bg-[#CFE3EB]/70 text-[#0F4C5C]"
              }`}
            >
              {failedHere ? "!" : done ? "✓" : idx + 1}
            </span>
            <div className="min-w-0">
              <div className="truncate text-[11px] font-semibold leading-tight">{step.label}</div>
              <div className="truncate text-[10px] opacity-75">{step.hint}</div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Unified Severity Distribution (Rings + Single Interactive Legend)          */
/* -------------------------------------------------------------------------- */

function SeverityDistributionCard({ counts, activeSeverity, onToggleSeverity }) {
  const [hoveredKey, setHoveredKey] = useState(null);
  const lowUnknown = (counts.low || 0) + (counts.unknown || 0);
  const total = (counts.critical || 0) + (counts.high || 0) + (counts.medium || 0) + lowUnknown;

  const rings = [
    { key: "low_unknown", filterKey: "unknown", label: "Low / Unknown", count: lowUnknown, color: "#94A3B8", track: "#F1F5F9", radius: 88, stroke: 15 },
    { key: "medium", filterKey: "medium", label: "Medium", count: counts.medium || 0, color: "#0F4C5C", track: "#CFE3EB", radius: 68, stroke: 15 },
    { key: "high", filterKey: "high", label: "High", count: counts.high || 0, color: "#F0B88A", track: "#FDF0E3", radius: 48, stroke: 15 },
    { key: "critical", filterKey: "critical", label: "Critical", count: counts.critical || 0, color: "#E8A5A0", track: "#FBEAE8", radius: 28, stroke: 15 },
  ];

  const isRingActive = (ring) => {
    if (!activeSeverity) return true;
    if (ring.key === "low_unknown") return activeSeverity === "low" || activeSeverity === "unknown";
    return activeSeverity === ring.key;
  };

  const centerValue = activeSeverity ? counts[activeSeverity] || 0 : total;
  const centerCaption = activeSeverity ? activeSeverity : "Total";

  return (
    <div className="flex h-full flex-col rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
      <div className="flex items-start justify-between gap-2">
        <div>
          <Eyebrow>Severity Distribution</Eyebrow>
          <h3 className="mt-1 text-base font-bold text-[#003441]">Findings by severity</h3>
          <p className="text-xs text-[#0F4C5C]/75">Click a ring or legend row to filter</p>
        </div>
        {activeSeverity && (
          <button
            type="button"
            onClick={() => onToggleSeverity(null)}
            className="rounded-xl bg-[#CFE3EB]/70 px-2.5 py-1 text-[11px] font-semibold text-[#003441] transition hover:bg-[#CFE3EB]"
          >
            Clear
          </button>
        )}
      </div>

      <div className="mt-5 grid flex-1 grid-cols-1 items-center gap-5 sm:grid-cols-2">
        {/* Concentric SVG Rings */}
        <div className="mx-auto w-full max-w-[210px]">
          <svg viewBox="0 0 212 212" className="h-auto w-full overflow-visible">
            {rings.map((ring) => {
              const active = isRingActive(ring);
              const selected = activeSeverity !== null && active;
              const hovered = hoveredKey === ring.key;
              const ratio = total > 0 ? Math.max(ring.count > 0 ? 0.14 : 0.03, ring.count / total) : 0;
              const circ = 2 * Math.PI * ring.radius;
              const offset = circ * (1 - Math.min(1, ratio + (ring.count > 0 ? 0.12 : 0)));

              return (
                <motion.g
                  key={ring.key}
                  style={{ transformOrigin: "106px 106px", cursor: "pointer" }}
                  animate={{ scale: selected ? 1.04 : hovered ? 1.05 : 1, opacity: active ? 1 : 0.4 }}
                  transition={{ duration: activeSeverity ? 0.2 : 0.15, ease: "easeOut" }}
                  onMouseEnter={() => setHoveredKey(ring.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                  onClick={() => onToggleSeverity(ring.filterKey)}
                >
                  <circle cx="106" cy="106" r={ring.radius} fill="none" stroke={ring.track} strokeWidth={ring.stroke} />
                  <motion.circle
                    cx="106"
                    cy="106"
                    r={ring.radius}
                    fill="none"
                    stroke={ring.color}
                    strokeWidth={ring.stroke}
                    strokeLinecap="round"
                    strokeDasharray={circ}
                    initial={{ strokeDashoffset: circ }}
                    animate={{ strokeDashoffset: ring.count > 0 ? offset : circ * 0.98 }}
                    transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
                    transform="rotate(-90 106 106)"
                    style={{ filter: hovered || selected ? `drop-shadow(0 0 8px ${ring.color}88)` : "none" }}
                  />
                </motion.g>
              );
            })}
            <g style={{ pointerEvents: "none" }}>
              <circle cx="106" cy="106" r="19" fill="#FFFFFF" />
              <text x="106" y="101" textAnchor="middle" dominantBaseline="central" className="fill-[#003441] text-[15px] font-bold tabular-nums">
                {centerValue}
              </text>
              <text x="106" y="114" textAnchor="middle" dominantBaseline="central" className="fill-[#0F4C5C] text-[7px] font-semibold uppercase">
                {centerCaption}
              </text>
            </g>
          </svg>
        </div>

        {/* Single Unified Interactive Legend */}
        <div className="space-y-1.5">
          {SEVERITY_LEGEND.map((row) => {
            const count = counts[row.key] || 0;
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            const selected = activeSeverity === row.key;
            const dimmed = activeSeverity !== null && !selected;

            return (
              <button
                key={row.key}
                type="button"
                onClick={() => onToggleSeverity(row.key)}
                className={`flex w-full items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition ${
                  selected
                    ? "border-[#003441] bg-[#CFE3EB]/35"
                    : "border-[#CFE3EB]/70 bg-[#F9F9FA] hover:bg-[#CFE3EB]/25"
                }`}
                style={{ opacity: dimmed ? 0.45 : 1 }}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span
                    className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg"
                    style={{ backgroundColor: row.track }}
                  >
                    <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: row.color }} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-[#003441]">{row.label}</div>
                    <div className="truncate text-[10px] text-[#0F4C5C]/75">{row.desc}</div>
                  </div>
                </div>
                <div className="shrink-0 text-right tabular-nums">
                  <div className="text-sm font-bold leading-none text-[#003441]">{count}</div>
                  <div className="mt-0.5 text-[10px] text-[#0F4C5C]/70">{pct}%</div>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Pre-Scan Intake Hero (Upload Card + Visual Architecture Guide)             */
/* -------------------------------------------------------------------------- */

function PreScanIntake({ onUpload, isSubmitting, uploadStage, health }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [deviceInfo, setDeviceInfo] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState("");

  const caps = health?.extractor_capabilities;

  function pickFile(file) {
    if (!file) return;
    if (!isAllowedFile(file)) {
      setError("Unsupported file type. Upload .bin, .img, .gz, .img.gz, .rar, .zip, .7z, .tar.gz, or .tgz.");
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
    <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left: Upload Form */}
      <form
        onSubmit={handleSubmit}
        className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)] sm:p-8 lg:col-span-7"
      >
        <div>
          <Eyebrow>Step 1 · Upload Target</Eyebrow>
          <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-[#003441]">
            Analyze Router Firmware Statically
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-[#0F4C5C]/80">
            Drop a raw router image or compressed manufacturer package. IronRoot never boots or executes uploaded code.
          </p>

          <div
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => { e.preventDefault(); setDragActive(false); pickFile(e.dataTransfer?.files?.[0]); }}
            onClick={() => inputRef.current?.click()}
            className={`mt-6 cursor-pointer rounded-2xl border-2 border-dashed p-9 text-center transition ${
              dragActive
                ? "border-[#0F4C5C] bg-[#CFE3EB]/45"
                : "border-[#CFE3EB] bg-[#F9F9FA] hover:border-[#0F4C5C]/65 hover:bg-[#CFE3EB]/20"
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              accept=".bin,.img,.gz,.rar,.zip,.7z,.tgz,.tar.gz"
              className="hidden"
              onChange={(e) => pickFile(e.target.files?.[0])}
            />

            <div className="mx-auto mb-3.5 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#003441] text-white">
              <svg className="h-7 w-7" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 16V4m0 0l-4 4m4-4l4 4" />
                <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
              </svg>
            </div>

            {selectedFile ? (
              <div className="space-y-1.5">
                <div className="inline-flex max-w-full items-center gap-2 rounded-full bg-[#CFE3EB] px-4 py-1.5 font-mono text-xs font-bold text-[#003441]">
                  <span className="truncate">{selectedFile.name}</span>
                </div>
                <p className="text-xs text-[#0F4C5C] tabular-nums">
                  {formatBytes(selectedFile.size)}
                  {isArchiveFile(selectedFile)
                    ? " · Archive (requires Docker-isolated preprocessing)"
                    : " · Direct firmware image"}{" "}
                  — click to replace
                </p>
              </div>
            ) : (
              <div>
                <p className="text-sm font-bold text-[#003441]">
                  Drop firmware here, or click to browse files
                </p>
                <p className="mt-1 text-xs text-[#0F4C5C]/75">
                  Large files (&gt; 3.5 MB) upload automatically in chunked 3 MiB parts
                </p>
              </div>
            )}
          </div>

          {/* Explicit 2-row Format Legend */}
          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/80">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                Direct Firmware
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {FIRMWARE_EXT.map((ext) => (
                  <span key={ext} className="rounded-full bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-[#003441] ring-1 ring-[#CFE3EB]">
                    {ext}
                  </span>
                ))}
              </div>
            </div>
            <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/80">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                Docker-Isolated Archives
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {ARCHIVE_EXT.map((ext) => (
                  <span key={ext} className="rounded-full bg-[#CFE3EB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#003441]">
                    {ext}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-5">
            <label htmlFor="device-info" className="block text-xs font-bold text-[#003441]">
              Device label <span className="font-normal text-[#0F4C5C]/65">(optional)</span>
            </label>
            <input
              id="device-info"
              type="text"
              maxLength={200}
              value={deviceInfo}
              onChange={(e) => setDeviceInfo(e.target.value)}
              placeholder="e.g., OpenWrt x86 squashfs-combined or DVRF v0.3 MIPS"
              className="mt-1.5 w-full rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3.5 py-2.5 text-xs text-[#003441] placeholder-[#0F4C5C]/45 outline-none transition focus:border-[#0F4C5C]"
            />
          </div>

          {isSubmitting && uploadStage && (
            <div className="mt-4 flex items-center gap-2.5 rounded-xl bg-[#CFE3EB]/70 px-4 py-2.5 text-xs font-semibold text-[#003441]">
              <span className="h-2 w-2 animate-pulse rounded-full bg-[#0F4C5C]" />
              <span>{uploadStage}</span>
            </div>
          )}

          {error && (
            <div className="mt-4 rounded-xl bg-[#FBEAE8] px-4 py-2.5 text-xs font-semibold text-[#8C3B35]">
              {error}
            </div>
          )}
        </div>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[#CFE3EB] pt-5">
          <span className="text-[11px] font-medium text-[#0F4C5C]/80">
            Zero execution · Read-only input · Sanitized evidence
          </span>
          <button
            type="submit"
            disabled={isSubmitting || !selectedFile}
            className="rounded-xl bg-[#003441] px-6 py-2.5 text-xs font-bold text-white transition hover:bg-[#0F4C5C] disabled:bg-[#CFE3EB] disabled:text-[#0F4C5C]"
          >
            {isSubmitting ? uploadStage || "Uploading..." : "Start Static Scan"}
          </button>
        </div>
      </form>

      {/* Right: Deep Teal Pipeline Guide Card */}
      <aside className="flex flex-col justify-between rounded-2xl bg-[#003441] p-6 text-white sm:p-8 lg:col-span-5">
        <div>
          <div className="text-[11px] font-bold uppercase tracking-[0.12em] text-[#CFE3EB]">
            Analysis Pipeline
          </div>
          <h3 className="mt-1.5 text-xl font-bold tracking-tight">
            What happens after upload
          </h3>
          <p className="mt-1 text-xs text-[#CFE3EB]/80">
            Five deterministic static stages turn raw router images into prioritized fixes.
          </p>

          <ol className="mt-6 space-y-3.5">
            {HOW_IT_WORKS_STEPS.map((st) => (
              <li key={st.num} className="flex items-start gap-3">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-xl bg-[#0F4C5C] font-mono text-[11px] font-bold text-[#CFE3EB]">
                  {st.num}
                </span>
                <div>
                  <div className="text-xs font-bold text-white">{st.title}</div>
                  <div className="mt-0.5 text-[11px] leading-relaxed text-[#CFE3EB]/80">{st.desc}</div>
                </div>
              </li>
            ))}
          </ol>
        </div>

        {/* Live Environment Capabilities */}
        <div className="mt-7 rounded-xl bg-[#0F4C5C] p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#CFE3EB]">
            Live Runtime Environment
          </div>
          <div className="mt-2.5 space-y-1.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#CFE3EB]/85">Firmware extraction</span>
              <span className="font-semibold text-white">
                {caps?.docker_available
                  ? "Docker Isolated"
                  : caps?.allow_unisolated_fallback
                  ? "Python Dev Mode"
                  : caps
                  ? "Docker Required"
                  : "Checking…"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#CFE3EB]/85">Archive preprocessing</span>
              <span className="font-semibold text-white">
                {caps?.docker_available ? "Available (Docker)" : "Fail-closed (needs Docker)"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#CFE3EB]/85">Execution policy</span>
              <span className="font-semibold text-white">Static Only</span>
            </div>
          </div>
        </div>
      </aside>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Firmware Candidate Selector                                                */
/* -------------------------------------------------------------------------- */

function CandidateSelector({ candidates, onSelectCandidate, isSubmitting }) {
  const [chosenId, setChosenId] = useState("");
  const [error, setError] = useState("");

  async function handleConfirm() {
    if (!chosenId) {
      setError("Please select one firmware image to continue.");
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
          <Eyebrow>Action Required · Candidate Selection</Eyebrow>
          <h3 className="mt-1 text-base font-bold text-[#003441]">
            Choose which firmware image to analyze
          </h3>
          <p className="mt-1 text-xs text-[#0F4C5C]/80">
            Multiple valid router firmware candidates were discovered inside the uploaded archive. IronRoot never merges images or guesses automatically.
          </p>
        </div>
        <span className="rounded-full bg-[#FDF0E3] px-3 py-1 font-mono text-xs font-semibold text-[#8A4E1F] tabular-nums">
          {candidates.length} candidates
        </span>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
        {candidates.map((cand) => {
          const isChosen = chosenId === cand.candidate_id;
          return (
            <label
              key={cand.candidate_id}
              className={`flex cursor-pointer items-start gap-3 rounded-2xl border p-4 transition ${
                isChosen ? "border-[#003441] bg-[#CFE3EB]/35" : "border-[#CFE3EB] bg-[#F9F9FA] hover:bg-[#CFE3EB]/20"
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
                  <span className="break-all font-mono text-xs font-bold text-[#003441]">{cand.filename}</span>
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
          className="rounded-xl bg-[#003441] px-5 py-2 text-xs font-bold text-white transition hover:bg-[#0F4C5C] disabled:bg-[#CFE3EB] disabled:text-[#0F4C5C]"
        >
          {isSubmitting ? "Starting Analysis..." : "Analyze Selected Firmware"}
        </button>
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Sticky Finding Inspector (Right Pane of Workbench)                         */
/* -------------------------------------------------------------------------- */

function FindingInspector({ finding, checkedSteps, onToggleStep }) {
  if (!finding) {
    return (
      <div className="flex min-h-[340px] flex-col items-center justify-center rounded-2xl border border-[#CFE3EB] bg-white p-8 text-center shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
        <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-2xl bg-[#CFE3EB]/60 text-[#003441]">
          <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
        </div>
        <h4 className="text-sm font-bold text-[#003441]">Select a finding to inspect</h4>
        <p className="mt-1 max-w-xs text-xs text-[#0F4C5C]/75">
          View separate risk fields, sanitized evidence, developer remediation checklist, and verification steps here.
        </p>
      </div>
    );
  }

  const checklist = finding.remediation_checklist || [];
  const completedCount = checklist.filter((_, idx) => checkedSteps[`${finding.finding_id}:${idx}`]).length;

  return (
    <motion.div
      key={finding.finding_id}
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: "easeOut" }}
      className="rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)] sm:p-6"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#CFE3EB] pb-4">
        <div className="min-w-0">
          <Eyebrow>{CATEGORY_LABEL[finding.category] || finding.category}</Eyebrow>
          <h4 className="mt-1 break-all font-mono text-sm font-bold text-[#003441]">
            {finding.finding_id}
          </h4>
        </div>
        <span className="shrink-0 rounded-full bg-[#F9F9FA] px-2.5 py-1 text-[10px] font-semibold text-[#0F4C5C] ring-1 ring-[#CFE3EB]">
          {finding.status === "verified" ? "Verified" : "Requires review"}
        </span>
      </div>

      {/* 3 Separate Risk Dimension Tiles (never collapsed) */}
      <div className="mt-4 grid grid-cols-3 gap-2.5">
        <div className="rounded-xl bg-[#F9F9FA] p-2.5 text-center ring-1 ring-[#CFE3EB]/80">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">Severity</div>
          <div className="mt-1.5">
            <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-bold capitalize ${SEVERITY_BADGE_CLASS[finding.severity] || SEVERITY_BADGE_CLASS.unknown}`}>
              {finding.severity}
            </span>
          </div>
        </div>
        <div className="rounded-xl bg-[#F9F9FA] p-2.5 text-center ring-1 ring-[#CFE3EB]/80">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">Confidence</div>
          <div className="mt-1.5 text-xs font-bold capitalize text-[#003441]">{finding.confidence}</div>
        </div>
        <div className="rounded-xl bg-[#F9F9FA] p-2.5 text-center ring-1 ring-[#CFE3EB]/80">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">Priority</div>
          <div className="mt-1.5 font-mono text-xs font-bold text-[#003441]">
            {String(finding.priority).split(" ")[0]}
          </div>
        </div>
      </div>

      {/* Priority Reasoning */}
      {finding.priority_reason && (
        <div className="mt-4 rounded-xl bg-[#CFE3EB]/35 px-3.5 py-2.5 text-[11px] leading-relaxed text-[#003441]">
          <strong className="font-bold">Why this priority: </strong>
          {finding.priority_reason}
        </div>
      )}

      {/* Sanitized Evidence Block */}
      <div className="mt-4">
        <div className="mb-1.5 flex items-center justify-between">
          <span className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
            Sanitized Evidence
          </span>
          <CopyButton value={finding.evidence} label="Copy evidence" />
        </div>
        <div className="break-words rounded-xl bg-[#003441] p-3.5 font-mono text-[11px] leading-relaxed text-[#F9F9FA]">
          {finding.evidence}
        </div>
      </div>

      {/* Remediation Summary */}
      <div className="mt-4">
        <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
          Recommended Remediation
        </div>
        <p className="mt-1 text-xs leading-relaxed text-[#003441]">{finding.remediation}</p>
      </div>

      {/* Interactive Developer Remediation Checklist */}
      {checklist.length > 0 && (
        <div className="mt-4">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
              Developer Checklist
            </span>
            <span className="rounded-full bg-[#CFE3EB]/70 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#003441] tabular-nums">
              {completedCount}/{checklist.length} done
            </span>
          </div>
          <ul className="space-y-1.5">
            {checklist.map((step, idx) => {
              const done = Boolean(checkedSteps[`${finding.finding_id}:${idx}`]);
              return (
                <li key={idx}>
                  <button
                    type="button"
                    onClick={() => onToggleStep(finding.finding_id, idx)}
                    className="flex w-full items-start gap-2.5 rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3 py-2 text-left text-[11px] leading-snug transition hover:bg-[#CFE3EB]/25"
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

      {/* Verification Steps */}
      {finding.verification_steps?.length > 0 && (
        <div className="mt-4 rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
            How to Verify Fix
          </div>
          <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-[#003441]">
            {finding.verification_steps.map((v, idx) => (
              <li key={idx}>{v}</li>
            ))}
          </ol>
        </div>
      )}
    </motion.div>
  );
}

/* -------------------------------------------------------------------------- */
/* Section 3 — Validation & Evaluation Metrics Panel                          */
/* -------------------------------------------------------------------------- */

function ValidationPanel({ validation, loading, error, onRefresh, reaction, onReact }) {
  const bench = validation?.benchmark;
  const op = validation?.operational;
  const ml = bench?.ml_validation;
  const am = op?.archive_metrics;
  const archs = bench?.architectures_verified || [];

  return (
    <section className="mt-10 border-t border-[#CFE3EB] pt-8">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <Eyebrow>Step 3 · Platform Validation &amp; Evaluation</Eyebrow>
          <h2 className="mt-1 text-lg font-bold tracking-tight text-[#003441]">
            Mandatory Metrics &amp; Benchmarks
          </h2>
          <p className="mt-0.5 text-xs text-[#0F4C5C]/75">
            Synthetic labelled benchmark results are kept strictly separate from live operational telemetry and ML diagnostics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {bench?.executed_at && (
            <span className="hidden rounded-full bg-[#CFE3EB]/65 px-3 py-1 text-[10px] font-semibold text-[#003441] sm:inline-flex">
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
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">
            Extraction Success Rate
          </div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? formatRate(bench.extraction_success_rate) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {bench ? `Labelled: ${bench.extraction_succeeded}/${bench.extraction_attempted}` : "—"}
          </div>
          {op && (
            <div className="mt-0.5 text-[10px] text-[#0F4C5C]/65 tabular-nums">
              Live: {formatRate(op.extraction_success_rate)} ({op.extraction_succeeded}/{op.extraction_attempted})
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">
            True-Positive Count
          </div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? bench.true_positive_count : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {bench ? `FP: ${bench.false_positive_count} · TN: ${bench.controlled_true_negatives}` : "—"}
          </div>
          <div className="mt-0.5 text-[10px] text-[#0F4C5C]/65">Labelled test fixtures</div>
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">
            False-Positive Rate
          </div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? formatRate(bench.controlled_fpr) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            Formula: FP / (FP + TN)
          </div>
          <div className="mt-0.5 text-[10px] text-[#0F4C5C]/65">
            {bench ? `${bench.controlled_benign_units} benign units` : "Labelled only"}
          </div>
        </div>

        <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]/75">
            Scan Duration
          </div>
          <div className="mt-1.5 text-2xl font-bold text-[#003441] tabular-nums">
            {bench ? `${bench.scan_duration_seconds}s` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#0F4C5C]/75 tabular-nums">
            {op?.duration_stats?.average_seconds != null
              ? `Live avg: ${op.duration_stats.average_seconds}s`
              : "Benchmark elapsed"}
          </div>
          <div className="mt-0.5 text-[10px] text-[#0F4C5C]/65">
            {op?.duration_stats?.latest_seconds != null
              ? `Latest: ${op.duration_stats.latest_seconds}s`
              : "3 synthetic images"}
          </div>
        </div>

        <div className="col-span-2 rounded-2xl bg-[#003441] p-4 text-white lg:col-span-1">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#CFE3EB]">
            Precision (Supporting)
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums">
            {bench ? formatRate(bench.precision) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#CFE3EB]/85">Formula: TP / (TP + FP)</div>
          {archs.length > 0 && (
            <div className="mt-1.5 inline-flex rounded-full bg-[#0F4C5C] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#CFE3EB]">
              {archs.join(" · ")}
            </div>
          )}
        </div>
      </div>

      {/* Separate Diagnostics Row */}
      <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* ML vs Baseline Comparison Table */}
        {ml?.comparison && (
          <div className="rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)] lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <Eyebrow>ML Diagnostics (Separate from PS Metrics)</Eyebrow>
                <h3 className="mt-1 text-sm font-bold text-[#003441]">
                  Isolation Forest vs. Baseline Triage
                </h3>
              </div>
              <span className="rounded-full bg-[#F9F9FA] px-2.5 py-1 font-mono text-[10px] font-semibold text-[#0F4C5C] ring-1 ring-[#CFE3EB]">
                {ml.dataset.total_binaries} binaries · k={ml.dataset.review_budget_k}
              </span>
            </div>

            <div className="mt-3 overflow-x-auto">
              <table className="w-full min-w-[420px] text-left text-xs">
                <thead>
                  <tr className="border-b border-[#CFE3EB] text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                    <th className="py-2 pr-3">Strategy</th>
                    <th className="py-2 pr-3 text-right">Recall@k</th>
                    <th className="py-2 pr-3 text-right">Precision@k</th>
                    <th className="py-2 text-right">FPR@k</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#CFE3EB]/60">
                  {[
                    { key: "ml_isolation_forest", label: "Isolation Forest (ML)", highlight: true },
                    { key: "baseline_file_size", label: "File-Size Baseline", highlight: false },
                    { key: "baseline_alphabetical", label: "Alphabetical Baseline", highlight: false },
                    { key: "baseline_random_expected", label: "Random Baseline (Expected)", highlight: false },
                  ].map(({ key, label, highlight }) => {
                    const row = ml.comparison[key];
                    if (!row) return null;
                    return (
                      <tr key={key} className={highlight ? "bg-[#CFE3EB]/30 font-semibold" : ""}>
                        <td className="py-2.5 pr-3 text-[#003441]">{label}</td>
                        <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-[#003441]">{formatRate(row.recall_at_k)}</td>
                        <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-[#003441]">{formatRate(row.precision_at_k)}</td>
                        <td className="py-2.5 text-right font-mono tabular-nums text-[#003441]">{formatRate(row.controlled_fpr_at_k)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {ml.ml_limitations && (
              <p className="mt-3 text-[11px] leading-relaxed text-[#0F4C5C]/75">
                <strong className="text-[#003441]">Limitations: </strong>
                {ml.ml_limitations}
              </p>
            )}
          </div>
        )}

        {/* Right Card: Archive Telemetry (if present) + Disclosures + Feedback */}
        <div className="flex flex-col justify-between gap-4 lg:col-span-5">
          {am && am.archive_attempted > 0 && (
            <div className="rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
              <Eyebrow>Archive Operational Telemetry</Eyebrow>
              <div className="mt-3 grid grid-cols-2 gap-3 text-xs">
                <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
                  <div className="text-[10px] text-[#0F4C5C]/75">Extraction rate</div>
                  <div className="mt-0.5 font-mono text-base font-bold text-[#003441] tabular-nums">
                    {formatRate(am.archive_extraction_success_rate)} ({am.archive_completed}/{am.archive_attempted})
                  </div>
                </div>
                <div className="rounded-xl bg-[#F9F9FA] p-3 ring-1 ring-[#CFE3EB]/70">
                  <div className="text-[10px] text-[#0F4C5C]/75">Security rejections</div>
                  <div className="mt-0.5 font-mono text-base font-bold text-[#8C3B35] tabular-nums">
                    {am.archive_security_rejected}
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="flex flex-1 flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
            <div>
              <Eyebrow>Methodology &amp; Scope Disclosures</Eyebrow>
              <p className="mt-1.5 text-[11px] leading-relaxed text-[#0F4C5C]/80">
                {bench?.methodology_note ||
                  "FPR is computed strictly over explicitly labelled benign units in the controlled synthetic benchmark."}
              </p>
              <p className="mt-2 text-[11px] leading-relaxed text-[#0F4C5C]/80">
                Binary checks use PyELFTools metadata &amp; custom YARA pattern indicators (not full inter-procedural taint analysis). Static configuration hits do not prove active runtime listeners.
              </p>
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-[#CFE3EB] pt-4">
              <span className="text-xs font-medium text-[#0F4C5C]">How does this build look?</span>
              <div className="flex gap-1.5">
                {REACTION_OPTIONS.map((opt) => (
                  <motion.button
                    key={opt.id}
                    type="button"
                    title={opt.label}
                    whileTap={{ scale: 0.9 }}
                    onClick={() => onReact(opt.id)}
                    className={`flex h-8 w-8 items-center justify-center rounded-xl text-sm transition ${
                      reaction === opt.id ? "bg-[#003441]" : "bg-[#F9F9FA] ring-1 ring-[#CFE3EB] hover:bg-[#CFE3EB]/60"
                    }`}
                  >
                    {opt.emoji}
                  </motion.button>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Main IronRoot Dashboard                                                    */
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
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [checkedSteps, setCheckedSteps] = useState({});
  const [reaction, setReaction] = useState(null);

  const workbenchRef = useRef(null);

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
    setSelectedFindingId(null);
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
    setSelectedFindingId(null);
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

  const tabCounts = useMemo(() => {
    const out = {};
    for (const tab of MODULE_TABS) {
      out[tab.id] = tab.categories
        ? findings.filter((f) => tab.categories.includes(f.category)).length
        : findings.length;
    }
    return out;
  }, [findings]);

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

  // Keep right-side inspector populated automatically when filtered findings exist.
  useEffect(() => {
    if (filteredFindings.length === 0) {
      setSelectedFindingId(null);
    } else if (!filteredFindings.some((f) => f.finding_id === selectedFindingId)) {
      setSelectedFindingId(filteredFindings[0].finding_id);
    }
  }, [filteredFindings, selectedFindingId]);

  const selectedFinding = useMemo(
    () => filteredFindings.find((f) => f.finding_id === selectedFindingId) || null,
    [filteredFindings, selectedFindingId]
  );

  const priorityHeadline = useMemo(() => {
    const counts = { P1: 0, P2: 0, P3: 0, P4: 0 };
    for (const f of findings) {
      const k = String(f.priority || "").slice(0, 2);
      if (k in counts) counts[k] += 1;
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
  const invTotal = scan?.inventory_summary?.total ?? 0;
  const invSegments = [
    { label: "Bin", count: scan?.inventory_summary?.binary ?? 0, color: "#003441" },
    { label: "Cfg", count: scan?.inventory_summary?.config_text ?? 0, color: "#0F4C5C" },
    { label: "Lib", count: scan?.inventory_summary?.library ?? 0, color: "#94A3B8" },
    { label: "Web", count: scan?.inventory_summary?.web_resource ?? 0, color: "#F0B88A" },
    { label: "Other", count: scan?.inventory_summary?.other ?? 0, color: "#CFE3EB" },
  ];

  const totalFindings = RESULTS_STATUSES.has(scan?.status)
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
      {/* Sticky Navigation Header */}
      <header className="sticky top-0 z-30 border-b border-[#CFE3EB] bg-white/95 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#003441] text-white">
              <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2.5l7.5 3.2v5.8c0 4.6-3.2 8.7-7.5 10-4.3-1.3-7.5-5.4-7.5-10V5.7L12 2.5z" />
                <rect x="9" y="9" width="6" height="6" rx="1" />
              </svg>
            </div>
            <div>
              <div className="text-base font-bold leading-tight tracking-tight text-[#003441]">IronRoot</div>
              <div className="text-[11px] text-[#0F4C5C]/75">Static Firmware Security Platform</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="hidden items-center gap-1.5 rounded-full bg-[#F9F9FA] px-3 py-1.5 text-[11px] font-medium text-[#0F4C5C] ring-1 ring-[#CFE3EB] sm:inline-flex">
              <span className={`h-1.5 w-1.5 rounded-full ${connError ? "bg-[#E8A5A0]" : health ? "bg-[#0F4C5C]" : "bg-[#94A3B8]"}`} />
              {connError ? "API Offline" : health ? "API Connected" : "Connecting…"}
            </span>
            {scan && (
              <button
                type="button"
                onClick={handleReset}
                className="rounded-xl bg-[#CFE3EB]/70 px-3.5 py-1.5 text-xs font-semibold text-[#003441] transition hover:bg-[#CFE3EB]"
              >
                New Scan
              </button>
            )}
            <span className="inline-flex items-center gap-2 rounded-full bg-[#CFE3EB] px-4 py-1.5 text-xs font-semibold text-[#003441]">
              <motion.span
                className="h-2 w-2 rounded-full bg-[#0F4C5C]"
                animate={{ opacity: [1, 0.45, 1], scale: [1, 1.15, 1] }}
                transition={{ duration: 2, repeat: Infinity, ease: "easeInOut" }}
              />
              Safe Static Mode
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] px-4 py-7 sm:px-6 lg:px-8">
        {/* Backend Connectivity Alert */}
        {connError && (
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#E8A5A0] bg-[#FBEAE8] px-5 py-3.5 text-xs text-[#8C3B35]">
            <span>
              <strong>Backend connectivity issue:</strong> {connError}
            </span>
            <button
              type="button"
              onClick={loadBootstrap}
              className="rounded-xl bg-[#003441] px-3.5 py-1.5 font-semibold text-white hover:bg-[#0F4C5C]"
            >
              Retry Connection
            </button>
          </div>
        )}

        {!scan ? (
          <PreScanIntake
            onUpload={handleUpload}
            isSubmitting={isUploading}
            uploadStage={uploadStage}
            health={health}
          />
        ) : (
          <div className="space-y-6">
            {/* Active Scan Header + Visual 5-Step Pipeline Stepper */}
            <section className="rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)] sm:p-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <Eyebrow>Step 1 · Scan Target</Eyebrow>
                    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${stDisplay.pill}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${stDisplay.dot}`} />
                      {stDisplay.label}
                    </span>
                  </div>
                  <h2 className="mt-1.5 break-all font-mono text-lg font-bold text-[#003441]">
                    {scan.filename}
                  </h2>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-[#0F4C5C]">
                    <span className="font-mono">SHA-256: {scan.sha256.slice(0, 24)}…</span>
                    <CopyButton value={scan.sha256} label="Copy SHA-256" />
                    <span>·</span>
                    <span className="tabular-nums">{formatBytes(scan.file_size)}</span>
                    {scan.device_info && (
                      <>
                        <span>·</span>
                        <span>{scan.device_info}</span>
                      </>
                    )}
                  </div>
                  <p className="mt-2 text-xs font-medium text-[#003441]">{scan.stage_message}</p>
                </div>

                <div className="flex flex-col items-end gap-2">
                  <span className="rounded-xl bg-[#F9F9FA] px-3.5 py-1.5 font-mono text-lg font-bold text-[#003441] ring-1 ring-[#CFE3EB] tabular-nums">
                    {scan.progress}%
                  </span>
                  {RESULTS_STATUSES.has(scan.status) && (
                    <button
                      type="button"
                      onClick={() => workbenchRef.current?.scrollIntoView({ behavior: "smooth" })}
                      className="rounded-xl bg-[#003441] px-3.5 py-1.5 text-[11px] font-semibold text-white transition hover:bg-[#0F4C5C]"
                    >
                      Jump to Findings ↓
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-4 h-2 w-full overflow-hidden rounded-full bg-[#CFE3EB]/50">
                <motion.div
                  className={`h-full rounded-full ${scan.status === "failed" ? "bg-[#E8A5A0]" : "bg-[#003441]"}`}
                  initial={{ width: 0 }}
                  animate={{ width: `${Math.min(100, Math.max(0, scan.progress))}%` }}
                  transition={{ duration: 0.35, ease: "easeOut" }}
                />
              </div>

              <PipelineStepper scan={scan} />
            </section>

            {/* 4 Spacious KPI Summary Cards */}
            <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {/* 1. File Inventory */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <div>
                  <Eyebrow>File Inventory</Eyebrow>
                  <div className="mt-2 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-[#003441] tabular-nums">
                      <CountUp value={invTotal} />
                    </span>
                    <span className="text-xs text-[#0F4C5C]/75">extracted files</span>
                  </div>
                </div>
                <div className="mt-4">
                  <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#F1F5F9]">
                    {invTotal > 0 &&
                      invSegments.map((seg) =>
                        seg.count > 0 ? (
                          <div
                            key={seg.label}
                            title={`${seg.label}: ${seg.count}`}
                            style={{ width: `${(seg.count / invTotal) * 100}%`, backgroundColor: seg.color }}
                          />
                        ) : null
                      )}
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-[#0F4C5C] tabular-nums">
                    {invSegments.map((seg) => (
                      <span key={seg.label} className="inline-flex items-center gap-1">
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: seg.color }} />
                        {seg.label}: <strong className="text-[#003441]">{seg.count}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* 2. Isolation & Duration */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <Eyebrow>Isolation &amp; Timing</Eyebrow>
                <div className="my-2 flex items-center gap-3">
                  <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl bg-[#003441] text-white">
                    <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                      <rect x="4" y="11" width="16" height="10" rx="2" />
                      <path d="M8 11V7a4 4 0 018 0v4" />
                    </svg>
                  </div>
                  <div>
                    <div className="text-sm font-bold text-[#003441]">
                      {scan.isolation_mode === "docker_isolated" || scan.archive_metadata?.isolation_mode === "docker_isolated"
                        ? "Docker Isolated"
                        : scan.isolation_mode?.startsWith("unisolated_")
                        ? "Unisolated Dev Mode"
                        : "Pending"}
                    </div>
                    <div className="font-mono text-[11px] text-[#0F4C5C]/75">
                      {scan.extractor_engine || "Static analysis only"}
                    </div>
                  </div>
                </div>
                <div className="flex items-center justify-between border-t border-[#CFE3EB]/70 pt-2.5 text-xs">
                  <span className="text-[#0F4C5C]/75">Elapsed duration</span>
                  <span className="font-mono font-bold text-[#003441] tabular-nums">
                    {formatDuration(scan.duration_seconds)}
                  </span>
                </div>
              </div>

              {/* 3. Findings Summary */}
              <div className="flex flex-col justify-between rounded-2xl border border-[#CFE3EB] bg-white p-5 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                <div>
                  <Eyebrow>Findings Discovered</Eyebrow>
                  <div className="mt-2 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-[#003441] tabular-nums">
                      {totalFindings !== null ? <CountUp value={totalFindings} /> : "—"}
                    </span>
                    <span className="text-xs text-[#0F4C5C]/75">
                      {totalFindings !== null ? "total items" : "unavailable"}
                    </span>
                  </div>
                </div>
                {totalFindings !== null ? (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    <span className="rounded-full bg-[#FBEAE8] px-2.5 py-0.5 text-[11px] font-semibold text-[#8C3B35] tabular-nums">
                      {severityCounts.critical || 0} Critical
                    </span>
                    <span className="rounded-full bg-[#FDF0E3] px-2.5 py-0.5 text-[11px] font-semibold text-[#8A4E1F] tabular-nums">
                      {severityCounts.high || 0} High
                    </span>
                    <span className="rounded-full bg-[#CFE3EB] px-2.5 py-0.5 text-[11px] font-semibold text-[#003441] tabular-nums">
                      {severityCounts.medium || 0} Med
                    </span>
                  </div>
                ) : (
                  <p className="mt-3 text-[11px] text-[#0F4C5C]/75">
                    Hidden so failures never look like zero vulnerabilities.
                  </p>
                )}
              </div>

              {/* 4. Dark Precision Donut */}
              <motion.div
                whileHover={{ scale: 1.03, boxShadow: "0 12px 26px rgba(0,52,65,0.18)" }}
                transition={{ duration: 0.15, ease: "easeOut" }}
                className="flex items-center justify-between gap-4 rounded-2xl bg-[#003441] p-5 text-white"
              >
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-[0.12em] text-[#CFE3EB]">
                    Benchmark Precision
                  </div>
                  <div className="mt-1 text-3xl font-bold tabular-nums">
                    {precisionNum !== null ? `${precisionNum}%` : "N/A"}
                  </div>
                  <div className="mt-1 text-[11px] text-[#CFE3EB]/80">
                    TP / (TP + FP) · Labelled set
                  </div>
                </div>
                <div className="relative h-[88px] w-[88px] shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={precisionData}
                        dataKey="value"
                        innerRadius={30}
                        outerRadius={41}
                        startAngle={90}
                        endAngle={-270}
                        stroke="none"
                      >
                        <Cell fill="#CFE3EB" />
                        <Cell fill="#0F4C5C" />
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </motion.div>
            </section>

            {pollError && (
              <div className="rounded-2xl border border-[#E8A5A0] bg-[#FBEAE8] px-4 py-3 text-xs font-semibold text-[#8C3B35]">
                {pollError}
              </div>
            )}

            {/* Archive & Selected Firmware Metadata */}
            {scan.archive_metadata && (
              <div className="grid gap-4 md:grid-cols-2">
                <div className="rounded-2xl border border-[#CFE3EB] bg-white p-5 text-xs shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Eyebrow>Original Uploaded Archive</Eyebrow>
                    <div className="flex gap-1.5">
                      <span className="rounded-full bg-[#CFE3EB] px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase text-[#003441]">
                        {scan.archive_metadata.detected_format}
                      </span>
                      {scan.archive_metadata.security_rejected && (
                        <span className="rounded-full bg-[#FBEAE8] px-2.5 py-0.5 text-[10px] font-bold text-[#8C3B35]">
                          Security Rejection
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="mt-2.5 grid grid-cols-2 gap-1.5 text-[11px] text-[#0F4C5C]">
                    <span>Compressed: <strong className="text-[#003441]">{formatBytes(scan.archive_metadata.compressed_size)}</strong></span>
                    <span>Extracted: <strong className="text-[#003441]">{formatBytes(scan.archive_metadata.actual_extracted_size)}</strong></span>
                    <span>Entries: <strong className="text-[#003441]">{scan.archive_metadata.entries_count ?? "—"}</strong></span>
                    <span>Candidates: <strong className="text-[#003441]">{scan.archive_metadata.candidate_count ?? "—"}</strong></span>
                  </div>
                  <div className="mt-2 break-all font-mono text-[10px] text-[#0F4C5C]/75">
                    Archive SHA-256: {scan.archive_metadata.archive_sha256}
                  </div>
                </div>

                {scan.firmware_metadata && (
                  <div className="rounded-2xl border border-[#CFE3EB] bg-white p-5 text-xs shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Eyebrow>Selected Firmware Image</Eyebrow>
                      <span className="rounded-full bg-[#CFE3EB] px-2.5 py-0.5 font-mono text-[10px] font-bold text-[#003441]">
                        {scan.firmware_metadata.detected_format}
                      </span>
                    </div>
                    <div className="mt-2.5 space-y-1 text-[11px] text-[#0F4C5C]">
                      <div className="break-all">File: <strong className="font-mono text-[#003441]">{scan.firmware_metadata.filename}</strong> ({formatBytes(scan.firmware_metadata.file_size)})</div>
                      {scan.firmware_metadata.relative_archive_path && (
                        <div className="break-all font-mono text-[10px]">Archive path: {scan.firmware_metadata.relative_archive_path}</div>
                      )}
                      <div className="break-all font-mono text-[10px] text-[#0F4C5C]/75">Firmware SHA-256: {scan.firmware_metadata.sha256}</div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Status-Specific Panels */}
            {scan.status === "awaiting_firmware_selection" && (
              <CandidateSelector
                candidates={scan.firmware_candidates || []}
                onSelectCandidate={handleSelectCandidate}
                isSubmitting={isSelecting}
              />
            )}

            {scan.status === "unsupported" && (
              <div className="rounded-2xl border border-[#CFE3EB] bg-[#F1F5F9] p-6 text-center">
                <h3 className="text-base font-bold text-[#003441]">Unsupported Firmware or Archive</h3>
                <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#0F4C5C]">
                  {scan.error_message ||
                    "No supported router filesystem (SquashFS, JFFS2, CPIO) or valid firmware candidate was discovered. An unsupported scan never implies zero vulnerabilities."}
                </p>
              </div>
            )}

            {scan.status === "failed" && (
              <div className="rounded-2xl border border-[#E8A5A0] bg-[#FBEAE8] p-6">
                <h3 className="text-base font-bold text-[#8C3B35]">Assessment Failed</h3>
                <p className="mt-1 text-xs text-[#8C3B35]">
                  Finding counts are intentionally hidden because the assessment did not finish. A failed scan never indicates zero vulnerabilities.
                </p>
                {scan.error_message && (
                  <p className="mt-3 rounded-xl bg-white/80 px-3.5 py-2.5 font-mono text-[11px] text-[#8C3B35]">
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

            {/* Main Visual Charts + Master-Detail Workbench (completed or partial) */}
            {RESULTS_STATUSES.has(scan.status) && (
              <>
                {scan.status === "partial" && scan.failed_stages?.length > 0 && (
                  <div className="rounded-2xl border border-[#F0B88A] bg-[#FDF0E3] px-5 py-3.5 text-xs text-[#8A4E1F]">
                    <div className="font-bold">
                      Partial Results — {scan.failed_stages.length} scanner module(s) failed; remaining findings preserved:
                    </div>
                    <ul className="mt-1 list-disc pl-5 font-mono text-[11px]">
                      {scan.failed_stages.map((st) => (
                        <li key={st}>{st}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Visual Overview Row: Unified Rings+Legend | Stacked Bar Chart */}
                <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  <div className="lg:col-span-5">
                    <SeverityDistributionCard
                      counts={severityCounts}
                      activeSeverity={activeSeverity}
                      onToggleSeverity={(s) => setActiveSeverity((prev) => (prev === s ? null : s))}
                    />
                  </div>

                  <div className="flex flex-col rounded-2xl border border-[#CFE3EB] bg-white p-6 shadow-[0_1px_2px_rgba(0,52,65,0.04)] lg:col-span-7">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <Eyebrow>Scanner Coverage</Eyebrow>
                        <h3 className="mt-1 text-base font-bold text-[#003441]">
                          Findings by scanning stage
                        </h3>
                        <p className="text-xs text-[#0F4C5C]/75">
                          Top active bucket: <strong className="text-[#003441]">{priorityHeadline}</strong> (severity × confidence)
                        </p>
                      </div>
                      {/* Explicit inline bar legend */}
                      <div className="flex flex-wrap items-center gap-3 rounded-xl bg-[#F9F9FA] px-3 py-1.5 text-[10px] font-semibold text-[#003441] ring-1 ring-[#CFE3EB]/80">
                        {[
                          { label: "Critical", color: "#E8A5A0" },
                          { label: "High", color: "#F0B88A" },
                          { label: "Medium", color: "#0F4C5C" },
                          { label: "Low / Unk", color: "#94A3B8" },
                        ].map((item) => (
                          <span key={item.label} className="inline-flex items-center gap-1.5">
                            <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: item.color }} />
                            {item.label}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="mt-5 h-[220px] w-full flex-1">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={stageChartData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }} barCategoryGap="28%">
                          <CartesianGrid stroke="#CFE3EB" strokeDasharray="3 3" vertical={false} />
                          <XAxis dataKey="stage" axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#003441", fontWeight: 600 }} />
                          <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#0F4C5C" }} />
                          <Tooltip
                            cursor={{ fill: "rgba(207,227,235,0.35)" }}
                            contentStyle={{ borderRadius: "12px", border: "1px solid #CFE3EB", backgroundColor: "#FFFFFF", fontSize: "11px" }}
                          />
                          <Bar dataKey="critical" stackId="s" name="Critical" fill={SEVERITY_COLORS.critical} isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="high" stackId="s" name="High" fill={SEVERITY_COLORS.high} isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="medium" stackId="s" name="Medium" fill={SEVERITY_COLORS.medium} isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="low_unknown" stackId="s" name="Low / Unknown" fill={SEVERITY_COLORS.low} radius={[6, 6, 0, 0]} isAnimationActive={false} shape={<AnimatedBarShape />} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </section>

                {/* Master-Detail Findings Workbench */}
                <section ref={workbenchRef} className="scroll-mt-20">
                  <div className="mb-3.5">
                    <Eyebrow>Step 2 · Findings &amp; Remediation Workbench</Eyebrow>
                    <h2 className="mt-1 text-lg font-bold tracking-tight text-[#003441]">
                      Inspect Evidence &amp; Developer Checklists
                    </h2>
                  </div>

                  {/* Single Clean Filter Toolbar */}
                  <div className="rounded-2xl border border-[#CFE3EB] bg-white p-4 shadow-[0_1px_2px_rgba(0,52,65,0.04)]">
                    <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
                      <div className="flex gap-1.5 overflow-x-auto pb-1 xl:pb-0">
                        {MODULE_TABS.map((tab) => {
                          const active = activeTab === tab.id;
                          return (
                            <button
                              key={tab.id}
                              type="button"
                              onClick={() => setActiveTab(tab.id)}
                              className={`relative shrink-0 rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                                active ? "bg-[#003441] text-white" : "bg-[#F9F9FA] text-[#0F4C5C] ring-1 ring-[#CFE3EB] hover:bg-[#CFE3EB]/50"
                              }`}
                            >
                              {tab.label}
                              <span
                                className={`ml-1.5 rounded-full px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                                  active ? "bg-[#0F4C5C] text-[#CFE3EB]" : "bg-[#CFE3EB]/70 text-[#003441]"
                                }`}
                              >
                                {tabCounts[tab.id] ?? 0}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          value={searchQuery}
                          onChange={(e) => setSearchQuery(e.target.value)}
                          placeholder="Search ID, file, CVE, or evidence…"
                          className="w-full rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3.5 py-1.5 text-xs text-[#003441] placeholder-[#0F4C5C]/50 outline-none focus:border-[#0F4C5C] sm:w-56"
                        />
                        <select
                          aria-label="Filter verification status"
                          value={statusFilter}
                          onChange={(e) => setStatusFilter(e.target.value)}
                          className="rounded-xl border border-[#CFE3EB] bg-[#F9F9FA] px-3 py-1.5 text-xs font-medium text-[#003441] outline-none"
                        >
                          <option value="">All statuses</option>
                          <option value="requires_review">Requires review</option>
                          <option value="verified">Verified</option>
                        </select>
                        {activeSeverity && (
                          <button
                            type="button"
                            onClick={() => setActiveSeverity(null)}
                            className="rounded-full bg-[#003441] px-2.5 py-1 text-[10px] font-bold capitalize text-white"
                          >
                            {activeSeverity} ×
                          </button>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Master-Detail Split Grid */}
                  <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-12">
                    {/* Left: Scannable Findings List */}
                    <div className="rounded-2xl border border-[#CFE3EB] bg-white shadow-[0_1px_2px_rgba(0,52,65,0.04)] lg:col-span-6 xl:col-span-7">
                      <div className="flex items-center justify-between border-b border-[#CFE3EB] px-5 py-3 text-xs">
                        <span className="font-bold text-[#003441] tabular-nums">
                          Showing {filteredFindings.length} of {findings.length} findings
                        </span>
                        <span className="text-[11px] text-[#0F4C5C]/70">
                          Click any item to inspect →
                        </span>
                      </div>

                      <AnimatePresence mode="wait">
                        <motion.div
                          key={`${activeTab}-${activeSeverity || "all"}-${statusFilter}`}
                          initial={{ opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={{ opacity: 0 }}
                          transition={{ duration: 0.18, ease: "easeOut" }}
                        >
                          {filteredFindings.length === 0 ? (
                            <div className="px-6 py-14 text-center text-xs text-[#0F4C5C]">
                              No findings match the current filters.
                            </div>
                          ) : (
                            <ul className="max-h-[680px] divide-y divide-[#CFE3EB]/70 overflow-y-auto">
                              {filteredFindings.map((f) => {
                                const selected = selectedFindingId === f.finding_id;
                                return (
                                  <li key={f.finding_id}>
                                    <button
                                      type="button"
                                      onClick={() => setSelectedFindingId(f.finding_id)}
                                      className={`relative w-full px-5 py-4 text-left transition ${
                                        selected ? "bg-[#CFE3EB]/30" : "hover:bg-[#F9F9FA]"
                                      }`}
                                    >
                                      {selected && (
                                        <span className="absolute inset-y-0 left-0 w-1 rounded-r bg-[#003441]" />
                                      )}
                                      <div className="flex flex-wrap items-center gap-2">
                                        <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${SEVERITY_BADGE_CLASS[f.severity] || SEVERITY_BADGE_CLASS.unknown}`}>
                                          {f.severity}
                                        </span>
                                        <span className="rounded-md bg-[#F9F9FA] px-2 py-0.5 font-mono text-[10px] font-bold text-[#003441] ring-1 ring-[#CFE3EB]">
                                          {String(f.priority).split(" ")[0]}
                                        </span>
                                        <span className="text-[11px] font-semibold text-[#0F4C5C]">
                                          {CATEGORY_LABEL[f.category] || f.category}
                                        </span>
                                        <span className="ml-auto text-[10px] font-medium capitalize text-[#0F4C5C]/75">
                                          conf: {f.confidence}
                                        </span>
                                      </div>
                                      <p className="mt-2 line-clamp-2 font-mono text-[11px] leading-relaxed text-[#003441]">
                                        {f.evidence}
                                      </p>
                                    </button>
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </motion.div>
                      </AnimatePresence>
                    </div>

                    {/* Right: Sticky Inspector */}
                    <div className="lg:col-span-6 xl:col-span-5">
                      <div className="lg:sticky lg:top-20">
                        <FindingInspector
                          finding={selectedFinding}
                          checkedSteps={checkedSteps}
                          onToggleStep={toggleChecklistStep}
                        />
                      </div>
                    </div>
                  </div>
                </section>
              </>
            )}
          </div>
        )}

        {/* Section 3: Always-Visible Mandatory Validation Metrics */}
        <ValidationPanel
          validation={validation}
          loading={valLoading}
          error={valError}
          onRefresh={loadValidation}
          reaction={reaction}
          onReact={setReaction}
        />
      </main>
    </div>
  );
}
