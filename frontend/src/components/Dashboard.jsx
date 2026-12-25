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
import ironrootLogo from "../assets/ironroot-logo.png";
import {
  fetchFindings,
  fetchHealth,
  fetchScan,
  fetchValidationMetrics,
  selectFirmwareCandidate,
  uploadFirmware,
} from "../api.js";

/* -------------------------------------------------------------------------- */
/* Design Tokens — Aurora Indigo, Electric Violet & Luminous Cyan Crystal     */
/* Brand:    Midnight #1A1744 | Indigo #4F46E5 | Violet #7C3AED | Cyan #06B6D4*/
/* Severity: Critical #F43F5E/#FFE4E6/#9F1239 | High #FB923C/#FFEDD5/#9A3412  */
/*           Medium   #6366F1/#E0E7FF/#312E81 | Low #38BDF8 | Unknown #A78BFA */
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

const STAGE_TO_TAB = {
  Secrets: "secrets",
  Config: "config",
  CVE: "cve",
  Binary: "binary",
  YARA: "yara",
  ML: "ml",
};

const PRIORITY_FILTERS = ["", "P1", "P2", "P3", "P4"];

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
  critical: "#BE185D",
  high: "#7C3AED",
  medium: "#4338CA",
  low: "#0EA5E9",
  unknown: "#94A3C8",
};

const BAR_TOOLTIP_COLORS = {
  critical: "#BE185D",
  high: "#7C3AED",
  medium: "#4338CA",
  low_unknown: "#0EA5E9",
};

const SEVERITY_BADGE_CLASS = {
  critical: "bg-[#FCE7F3]/90 text-[#831843] ring-1 ring-[#BE185D]/35",
  high: "bg-[#EDE9FE]/90 text-[#4C1D95] ring-1 ring-[#7C3AED]/35",
  medium: "bg-[#E0E7FF]/90 text-[#1E1B4B] ring-1 ring-[#4338CA]/30",
  low: "bg-[#E0F2FE]/90 text-[#075985] ring-1 ring-[#0EA5E9]/35",
  unknown: "bg-[#EEF2FF]/90 text-[#3730A3] ring-1 ring-[#94A3C8]/45",
};

const SEVERITY_LEGEND = [
  { key: "critical", label: "Critical", color: "#BE185D", track: "#FCE7F3", desc: "Immediate exposure" },
  { key: "high", label: "High", color: "#7C3AED", track: "#EDE9FE", desc: "Serious weakness" },
  { key: "medium", label: "Medium", color: "#4338CA", track: "#E0E7FF", desc: "Defense-in-depth" },
  { key: "low", label: "Low", color: "#0EA5E9", track: "#E0F2FE", desc: "Hardening note" },
  { key: "unknown", label: "Unknown", color: "#94A3C8", track: "#EEF2FF", desc: "Unscored / ML signal" },
];

const STATUS_DISPLAY = {
  queued: { label: "Queued", pill: "bg-[#EDE9FE]/85 text-[#5B21B6]", dot: "bg-[#A78BFA]" },
  validating: { label: "Validating", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  archive_preprocessing: { label: "Extracting Archive", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  firmware_discovery: { label: "Discovering Firmware", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  awaiting_firmware_selection: { label: "Awaiting Selection", pill: "bg-[#FFEDD5]/90 text-[#9A3412]", dot: "bg-[#FB923C]" },
  extracting: { label: "Extracting", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  inventorying: { label: "Inventorying", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  scanning: { label: "Scanning", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  risk_scoring: { label: "Risk Scoring", pill: "bg-[#E0E7FF]/85 text-[#1A1744]", dot: "bg-[#433878] animate-pulse" },
  completed: { label: "Complete", pill: "bg-[#E0E7FF]/90 text-[#1A1744]", dot: "bg-[#433878]" },
  partial: { label: "Partial Results", pill: "bg-[#FFEDD5]/90 text-[#9A3412]", dot: "bg-[#FB923C]" },
  unsupported: { label: "Unsupported", pill: "bg-[#EDE9FE]/85 text-[#5B21B6]", dot: "bg-[#A78BFA]" },
  failed: { label: "Failed", pill: "bg-[#FFE4E6]/90 text-[#9F1239]", dot: "bg-[#F43F5E]" },
};

/* -------------------------------------------------------------------------- */
/* Helpers & Reusable Glass Primitives                                        */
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
  const { x = 0, y = 0, width = 0, height = 0, fill, index = 0, radius = 0, onClick } = props;
  if (!height || height <= 0) return null;
  const r = Array.isArray(radius) ? radius[0] : radius;
  return (
    <motion.rect
      x={x}
      width={width}
      fill={fill}
      rx={r}
      ry={r}
      style={{ cursor: onClick ? "pointer" : "default" }}
      initial={{ y: y + height, height: 0 }}
      animate={{ y, height }}
      whileHover={{ opacity: 0.86 }}
      transition={{ duration: 0.45, delay: index * 0.04, ease: [0.22, 1, 0.36, 1] }}
    />
  );
}

function Eyebrow({ children }) {
  return (
    <div className="text-[11px] font-bold uppercase tracking-[0.12em] text-[#433878]">
      {children}
    </div>
  );
}

function GlassCard({
  as: Tag = "div",
  variant = "panel",
  tilt = false,
  className = "",
  children,
  ...rest
}) {
  const cardRef = useRef(null);

  function handlePointerMove(e) {
    if (!tilt || e.pointerType !== "mouse") return;
    const el = cardRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const px = (e.clientX - rect.left) / rect.width - 0.5;
    const py = (e.clientY - rect.top) / rect.height - 0.5;
    const rx = Math.max(-3, Math.min(3, -py * 6));
    const ry = Math.max(-3, Math.min(3, px * 6));
    el.style.setProperty("--rx", `${rx.toFixed(2)}deg`);
    el.style.setProperty("--ry", `${ry.toFixed(2)}deg`);
  }

  function handlePointerLeave() {
    if (!tilt) return;
    const el = cardRef.current;
    if (!el) return;
    el.style.setProperty("--rx", "0deg");
    el.style.setProperty("--ry", "0deg");
  }

  const baseClass = variant === "dark" ? "glass-dark-prism" : "glass-panel";

  return (
    <Tag
      ref={cardRef}
      onPointerMove={tilt ? handlePointerMove : undefined}
      onPointerLeave={tilt ? handlePointerLeave : undefined}
      className={`${baseClass} glass-interactive ${className}`}
      {...rest}
    >
      <div className="relative z-10 flex h-full flex-col">{children}</div>
    </Tag>
  );
}

function AmbientGlassBackdrop() {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      <div
        className="ambient-orb-a absolute -left-28 top-6 h-[480px] w-[480px] rounded-full blur-3xl"
        style={{ background: "radial-gradient(circle, rgba(79, 70, 229, 0.30) 0%, rgba(124, 58, 237, 0.16) 48%, transparent 74%)" }}
      />
      <div
        className="ambient-orb-b absolute -right-24 top-20 h-[520px] w-[520px] rounded-full blur-3xl"
        style={{ background: "radial-gradient(circle, rgba(6, 182, 212, 0.32) 0%, rgba(56, 189, 248, 0.22) 52%, transparent 76%)" }}
      />
      <div
        className="ambient-orb-c absolute bottom-[-130px] left-1/4 h-[540px] w-[540px] rounded-full blur-3xl"
        style={{ background: "radial-gradient(circle, rgba(196, 181, 253, 0.56) 0%, rgba(244, 114, 182, 0.22) 55%, transparent 78%)" }}
      />
      {/* Sculpted iridescent frosted ring refracting visibly behind glass panels */}
      <div
        className="ambient-orb-b absolute left-[50%] top-[16%] h-[290px] w-[290px] rounded-full opacity-55 blur-xl"
        style={{
          border: "28px solid rgba(196, 181, 253, 0.55)",
          boxShadow: "0 0 70px rgba(79, 70, 229, 0.20)",
        }}
      />
    </div>
  );
}

function CheckDot({ checked }) {
  return (
    <span
      className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full transition-colors ${
        checked ? "bg-[#1A1744] text-white" : "bg-white/60 ring-1 ring-[#433878]/45"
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

function CopyButton({ value, label = "Copy", dark = false }) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    if (!value || !navigator.clipboard) return;
    navigator.clipboard
      .writeText(value)
      .then(() => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1600);
      })
      .catch(() => {});
  }

  return (
    <motion.button
      type="button"
      whileTap={{ scale: 0.94 }}
      onClick={handleCopy}
      className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-0.5 text-[10px] font-semibold transition ${
        dark
          ? "bg-white/15 text-[#E0E7FF] hover:bg-white/25"
          : "glass-pill text-[#1A1744] hover:bg-white/75"
      }`}
    >
      {copied ? (
        <>
          <svg viewBox="0 0 16 16" className="h-2.5 w-2.5" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
            <path d="M3.5 8.5L6.5 11.5L12.5 4.5" />
          </svg>
          Copied
        </>
      ) : (
        label
      )}
    </motion.button>
  );
}

function StageChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  const total = payload.reduce((acc, item) => acc + Number(item.value || 0), 0);
  return (
    <div className="glass-nav rounded-xl px-3.5 py-2.5 text-[11px] text-[#1A1744]">
      <div className="mb-1.5 flex items-center justify-between gap-4 border-b border-[#E0E7FF]/70 pb-1 font-bold">
        <span>{label}</span>
        <span className="font-mono tabular-nums">{total}</span>
      </div>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={entry.dataKey} className="flex items-center justify-between gap-4 tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-[#433878]">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: BAR_TOOLTIP_COLORS[entry.dataKey] || "#4338CA" }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-bold text-[#1A1744]">{entry.value}</span>
          </div>
        ))}
      </div>
      <div className="mt-1.5 border-t border-[#E0E7FF]/50 pt-1 text-[9px] font-medium text-[#433878]/80">
        Click bar to filter workbench
      </div>
    </div>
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
    <div className="mt-5 grid grid-cols-2 gap-2.5 sm:grid-cols-5">
      {STEPPER_STAGES.map((step, idx) => {
        const done = isComplete || isPartial || idx < activeIdx;
        const current = !isComplete && !isPartial && !isFailed && idx === activeIdx;
        const failedHere = isFailed && idx === activeIdx;

        return (
          <motion.div
            key={step.id}
            whileHover={{ y: -2 }}
            transition={{ type: "spring", stiffness: 360, damping: 26 }}
            className={`flex items-center gap-2.5 rounded-xl px-3 py-2.5 text-xs transition ${
              failedHere
                ? "bg-[#FFE4E6]/85 text-[#9F1239] ring-1 ring-[#F43F5E]/60 backdrop-blur-md"
                : current
                ? "bg-[#E0E7FF]/60 text-[#1A1744] ring-1 ring-[#433878]/40 backdrop-blur-md"
                : done
                ? "glass-inset text-[#1A1744]"
                : "bg-white/20 text-[#433878]/50 ring-1 ring-white/40"
            }`}
          >
            <span
              className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                failedHere
                  ? "bg-[#F43F5E] text-[#9F1239]"
                  : current
                  ? "bg-[#433878] text-white"
                  : done
                  ? "bg-[#1A1744] text-white"
                  : "bg-[#E0E7FF]/70 text-[#433878]"
              }`}
            >
              {failedHere ? "!" : done ? "✓" : idx + 1}
            </span>
            <div className="min-w-0">
              <div className="truncate text-[11px] font-bold leading-tight">{step.label}</div>
              <div className="truncate text-[10px] opacity-75">{step.hint}</div>
            </div>
          </motion.div>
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
    { key: "low_unknown", filterKey: "unknown", label: "Low / Unknown", count: lowUnknown, color: "#0EA5E9", track: "#E0F2FE", radius: 88, stroke: 15 },
    { key: "medium", filterKey: "medium", label: "Medium", count: counts.medium || 0, color: "#4338CA", track: "#E0E7FF", radius: 68, stroke: 15 },
    { key: "high", filterKey: "high", label: "High", count: counts.high || 0, color: "#7C3AED", track: "#EDE9FE", radius: 48, stroke: 15 },
    { key: "critical", filterKey: "critical", label: "Critical", count: counts.critical || 0, color: "#BE185D", track: "#FCE7F3", radius: 28, stroke: 15 },
  ];

  const isRingActive = (ring) => {
    if (!activeSeverity) return true;
    if (ring.key === "low_unknown") return activeSeverity === "low" || activeSeverity === "unknown";
    return activeSeverity === ring.key;
  };

  const centerValue = activeSeverity ? counts[activeSeverity] || 0 : total;
  const centerCaption = activeSeverity ? activeSeverity : "Total";

  return (
    <GlassCard className="h-full rounded-2xl p-6">
      <div className="flex items-start justify-between gap-2">
        <div>
          <Eyebrow>Severity Distribution</Eyebrow>
          <h3 className="mt-1 text-base font-extrabold text-[#1A1744]">Findings by severity</h3>
          <p className="text-xs text-[#433878]/75">Click a ring or legend row to filter</p>
        </div>
        {activeSeverity && (
          <motion.button
            type="button"
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            onClick={() => onToggleSeverity(null)}
            className="glass-pill rounded-xl px-2.5 py-1 text-[11px] font-semibold text-[#1A1744] transition hover:bg-white/80"
          >
            Clear
          </motion.button>
        )}
      </div>

      <div className="mt-5 grid flex-1 grid-cols-1 items-center gap-5 sm:grid-cols-2">
        {/* Concentric SVG Rings */}
        <div className="mx-auto w-full max-w-[214px]">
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
                  animate={{ scale: selected ? 1.04 : hovered ? 1.05 : 1, opacity: active ? 1 : 0.38 }}
                  transition={{ duration: activeSeverity ? 0.2 : 0.15, ease: "easeOut" }}
                  onMouseEnter={() => setHoveredKey(ring.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                  onClick={() => onToggleSeverity(ring.filterKey)}
                >
                  <circle cx="106" cy="106" r={ring.radius} fill="none" stroke={ring.track} strokeOpacity="0.65" strokeWidth={ring.stroke} />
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
                    style={{ filter: hovered || selected ? `drop-shadow(0 0 10px ${ring.color})` : "none" }}
                  />
                </motion.g>
              );
            })}
            <g style={{ pointerEvents: "none" }}>
              <circle cx="106" cy="106" r="19" fill="rgba(255,255,255,0.72)" />
              <text x="106" y="101" textAnchor="middle" dominantBaseline="central" className="fill-[#1A1744] text-[15px] font-extrabold tabular-nums">
                {centerValue}
              </text>
              <text x="106" y="114" textAnchor="middle" dominantBaseline="central" className="fill-[#433878] text-[7px] font-bold uppercase">
                {centerCaption}
              </text>
            </g>
          </svg>
        </div>

        {/* Single Unified Interactive Legend */}
        <div className="space-y-2">
          {SEVERITY_LEGEND.map((row) => {
            const count = counts[row.key] || 0;
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            const selected = activeSeverity === row.key;
            const dimmed = activeSeverity !== null && !selected;

            return (
              <motion.button
                key={row.key}
                type="button"
                whileHover={{ x: 2 }}
                whileTap={{ scale: 0.98 }}
                onClick={() => onToggleSeverity(row.key)}
                className={`flex w-full items-center justify-between gap-2 rounded-xl px-3 py-2 text-left transition ${
                  selected
                    ? "bg-[#E0E7FF]/55 ring-1 ring-[#1A1744]/55 backdrop-blur-md"
                    : "glass-inset hover:bg-white/55"
                }`}
                style={{ opacity: dimmed ? 0.42 : 1 }}
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span
                    className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg"
                    style={{ backgroundColor: row.track }}
                  >
                    <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: row.color }} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-[#1A1744]">{row.label}</div>
                    <div className="truncate text-[10px] text-[#433878]/75">{row.desc}</div>
                  </div>
                </div>
                <div className="shrink-0 text-right tabular-nums">
                  <div className="text-sm font-extrabold leading-none text-[#1A1744]">{count}</div>
                  <div className="mt-0.5 text-[10px] text-[#433878]/75">{pct}%</div>
                </div>
              </motion.button>
            );
          })}
        </div>
      </div>
    </GlassCard>
  );
}

/* -------------------------------------------------------------------------- */
/* Pre-Scan Intake Hero (Interactive Transparent Glass Upload Card)           */
/* -------------------------------------------------------------------------- */

function PreScanIntake({ onUpload, isSubmitting, uploadStage }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [deviceInfo, setDeviceInfo] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState("");

  const fileIsArchive = selectedFile ? isArchiveFile(selectedFile) : false;
  const fileIsLarge = selectedFile ? selectedFile.size > 3.5 * 1024 * 1024 : false;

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

  function clearFile(e) {
    e.stopPropagation();
    setSelectedFile(null);
    setError("");
    if (inputRef.current) inputRef.current.value = "";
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
    <section className="mx-auto max-w-3xl py-2 sm:py-6">
      <motion.div
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
      >
      <GlassCard
        as="form"
        onSubmit={handleSubmit}
        className="justify-between rounded-3xl p-6 sm:p-9"
      >
        <div>
          {/* Brand Emblem Row */}
          <div className="flex flex-wrap items-center gap-3">
            <img
              src={ironrootLogo}
              alt="IronRoot logo"
              className="h-11 w-11 rounded-2xl object-cover shadow-[0_8px_22px_rgba(79,70,229,0.28)] ring-1 ring-white/70"
            />
            <span className="glass-pill inline-flex items-center gap-2 rounded-full px-3.5 py-1 text-[11px] font-bold text-[#1A1744]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#433878]" />
              Static Firmware Analysis · Zero Execution
            </span>
          </div>

          <h1 className="mt-5 text-2xl font-extrabold tracking-tight text-[#1A1744] sm:text-3xl">
            Analyze Router Firmware Statically
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#433878]/85">
            Drop a raw router image or compressed manufacturer package. IronRoot unpacks, inventories, and scans statically—never booting or executing uploaded code.
          </p>

          {/* Magnetic Interactive Glass Dropzone */}
          <motion.div
            whileHover={{ scale: 1.008 }}
            animate={{ scale: dragActive ? 1.016 : 1 }}
            transition={{ type: "spring", stiffness: 320, damping: 24 }}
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
            className={`relative mt-6 cursor-pointer overflow-hidden rounded-2xl border-2 border-dashed p-9 text-center transition sm:p-11 ${
              dragActive
                ? "border-[#1A1744] bg-[#E0E7FF]/55 shadow-[0_0_0_6px_rgba(79,70,229,0.16)]"
                : isSubmitting
                ? "border-[#433878]/60 bg-[#E0E7FF]/35"
                : "border-[#433878]/25 bg-white/30 hover:border-[#433878]/55 hover:bg-white/45"
            }`}
          >
            {(dragActive || isSubmitting) && (
              <motion.div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 rounded-2xl ring-2 ring-[#433878]/40"
                animate={{ opacity: [0.35, 0.85, 0.35] }}
                transition={{ duration: 1.6, repeat: Infinity, ease: "easeInOut" }}
              />
            )}
            <input
              ref={inputRef}
              type="file"
              accept=".bin,.img,.gz,.rar,.zip,.7z,.tgz,.tar.gz"
              className="hidden"
              onChange={(e) => pickFile(e.target.files?.[0])}
            />

            <motion.div
              animate={dragActive ? { y: -4 } : { y: 0 }}
              transition={{ type: "spring", stiffness: 350, damping: 20 }}
              className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#1A1744] text-white shadow-[0_10px_24px_rgba(79,70,229,0.30)]"
            >
              <svg className="h-7 w-7" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 16V4m0 0l-4 4m4-4l4 4" />
                <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
              </svg>
            </motion.div>

            <AnimatePresence mode="wait">
              {selectedFile ? (
                <motion.div
                  key="selected"
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  className="space-y-2"
                >
                  <div className="inline-flex max-w-full items-center gap-2 rounded-full bg-[#1A1744] px-4 py-1.5 font-mono text-xs font-bold text-white shadow-sm">
                    <span className="truncate">{selectedFile.name}</span>
                    <button
                      type="button"
                      onClick={clearFile}
                      aria-label="Remove selected file"
                      className="ml-1 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-white/20 text-[10px] transition hover:bg-white/35"
                    >
                      ×
                    </button>
                  </div>
                  <p className="text-xs font-medium text-[#1A1744] tabular-nums">
                    {formatBytes(selectedFile.size)}
                    {fileIsArchive
                      ? " · Archive (Docker-isolated preprocessing)"
                      : " · Direct firmware image"}
                    {fileIsLarge ? " · Auto chunked 3 MiB upload" : ""}
                  </p>
                  <p className="text-[11px] text-[#433878]/75">Click anywhere inside to replace file</p>
                </motion.div>
              ) : (
                <motion.div
                  key="empty"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                >
                  <p className="text-sm font-bold text-[#1A1744]">
                    {dragActive ? "Release to stage firmware" : "Drop firmware here, or click to browse"}
                  </p>
                  <p className="mt-1 text-xs text-[#433878]/80">
                    Files larger than 3.5 MB automatically upload in chunked 3 MiB parts
                  </p>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>

          {/* Highlight-Reactive Format Chips */}
          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div
              className={`rounded-2xl p-3.5 transition ${
                selectedFile && !fileIsArchive
                  ? "bg-[#E0E7FF]/55 ring-1 ring-[#1A1744]/45 backdrop-blur-md"
                  : "glass-inset"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
                  Direct Firmware
                </span>
                {selectedFile && !fileIsArchive && (
                  <span className="rounded-full bg-[#1A1744] px-2 py-0.5 text-[9px] font-bold uppercase text-white">
                    Matched
                  </span>
                )}
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {FIRMWARE_EXT.map((ext) => (
                  <span
                    key={ext}
                    className="rounded-full bg-white/75 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#1A1744] ring-1 ring-[#E0E7FF]"
                  >
                    {ext}
                  </span>
                ))}
              </div>
            </div>

            <div
              className={`rounded-2xl p-3.5 transition ${
                selectedFile && fileIsArchive
                  ? "bg-[#E0E7FF]/65 ring-1 ring-[#1A1744]/45 backdrop-blur-md"
                  : "glass-inset"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
                  Docker-Isolated Archives
                </span>
                {selectedFile && fileIsArchive && (
                  <span className="rounded-full bg-[#1A1744] px-2 py-0.5 text-[9px] font-bold uppercase text-white">
                    Matched
                  </span>
                )}
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {ARCHIVE_EXT.map((ext) => (
                  <span
                    key={ext}
                    className="rounded-full bg-[#E0E7FF]/85 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#1A1744]"
                  >
                    {ext}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-5">
            <label htmlFor="device-info" className="block text-xs font-bold text-[#1A1744]">
              Device label <span className="font-normal text-[#433878]/65">(optional)</span>
            </label>
            <input
              id="device-info"
              type="text"
              maxLength={200}
              value={deviceInfo}
              onChange={(e) => setDeviceInfo(e.target.value)}
              placeholder="e.g., OpenWrt x86 squashfs-combined or DVRF v0.3 MIPS"
              className="glass-inset mt-1.5 w-full rounded-xl px-4 py-2.5 text-xs text-[#1A1744] placeholder-[#433878]/50 outline-none transition focus:bg-white/65 focus:ring-2 focus:ring-[#433878]/40"
            />
          </div>

          {isSubmitting && uploadStage && (
            <div className="mt-4 flex items-center gap-2.5 rounded-xl bg-[#E0E7FF]/70 px-4 py-2.5 text-xs font-semibold text-[#1A1744] backdrop-blur-md">
              <span className="h-2 w-2 animate-pulse rounded-full bg-[#433878]" />
              <span>{uploadStage}</span>
            </div>
          )}

          {error && (
            <div className="mt-4 rounded-xl bg-[#FFE4E6]/90 px-4 py-2.5 text-xs font-semibold text-[#9F1239] ring-1 ring-[#F43F5E]/50">
              {error}
            </div>
          )}
        </div>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-white/65 pt-5">
          <span className="text-[11px] font-medium text-[#433878]/85">
            Read-only input · Sanitized evidence · Static inspection
          </span>
          <motion.button
            type="submit"
            whileHover={!isSubmitting && selectedFile ? { scale: 1.02 } : undefined}
            whileTap={!isSubmitting && selectedFile ? { scale: 0.97 } : undefined}
            disabled={isSubmitting || !selectedFile}
            className="btn-aurora rounded-xl px-6 py-2.5 text-xs font-bold"
          >
            {isSubmitting ? uploadStage || "Uploading..." : "Start Static Scan"}
          </motion.button>
        </div>
      </GlassCard>
      </motion.div>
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
    <GlassCard className="mt-5 rounded-2xl p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Eyebrow>Action Required · Candidate Selection</Eyebrow>
          <h3 className="mt-1 text-base font-extrabold text-[#1A1744]">
            Choose which firmware image to analyze
          </h3>
          <p className="mt-1 text-xs text-[#433878]/80">
            Multiple valid router firmware candidates were discovered inside the uploaded archive. IronRoot never merges images or guesses automatically.
          </p>
        </div>
        <span className="rounded-full bg-[#FFEDD5]/90 px-3 py-1 font-mono text-xs font-semibold text-[#9A3412] tabular-nums">
          {candidates.length} candidates
        </span>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
        {candidates.map((cand) => {
          const isChosen = chosenId === cand.candidate_id;
          return (
            <motion.label
              key={cand.candidate_id}
              whileHover={{ y: -2 }}
              className={`flex cursor-pointer items-start gap-3 rounded-2xl p-4 transition ${
                isChosen
                  ? "bg-[#E0E7FF]/55 ring-1 ring-[#1A1744]/55 backdrop-blur-md"
                  : "glass-inset hover:bg-white/50"
              }`}
            >
              <input
                type="radio"
                name="fw-candidate"
                value={cand.candidate_id}
                checked={isChosen}
                onChange={() => setChosenId(cand.candidate_id)}
                className="mt-1 h-4 w-4 accent-[#1A1744]"
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="break-all font-mono text-xs font-bold text-[#1A1744]">{cand.filename}</span>
                  <span className="rounded-full bg-[#E0E7FF]/85 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#1A1744]">
                    {cand.detected_format}
                  </span>
                  <span className="glass-pill rounded-full px-2 py-0.5 font-mono text-[10px] text-[#433878] tabular-nums">
                    {formatBytes(cand.file_size)}
                  </span>
                </div>
                <p className="break-all font-mono text-[11px] text-[#433878]">Path: {cand.relative_path}</p>
                <p className="break-all font-mono text-[10px] text-[#433878]/75">SHA-256: {cand.sha256}</p>
              </div>
            </motion.label>
          );
        })}
      </div>

      {error && (
        <div className="mt-4 rounded-xl bg-[#FFE4E6]/90 px-3.5 py-2 text-xs font-semibold text-[#9F1239]">
          {error}
        </div>
      )}

      <div className="mt-5 flex justify-end">
        <button
          type="button"
          onClick={handleConfirm}
          disabled={!chosenId || isSubmitting}
          className="btn-aurora rounded-xl px-5 py-2 text-xs font-bold"
        >
          {isSubmitting ? "Starting Analysis..." : "Analyze Selected Firmware"}
        </button>
      </div>
    </GlassCard>
  );
}

/* -------------------------------------------------------------------------- */
/* Sticky Glass Finding Inspector (Right Pane of Workbench)                   */
/* -------------------------------------------------------------------------- */

function FindingInspector({ finding, checkedSteps, onToggleStep }) {
  if (!finding) {
    return (
      <GlassCard className="min-h-[340px] items-center justify-center rounded-2xl p-8 text-center">
        <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-2xl bg-[#E0E7FF]/70 text-[#1A1744]">
          <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
        </div>
        <h4 className="text-sm font-bold text-[#1A1744]">Select a finding to inspect</h4>
        <p className="mx-auto mt-1 max-w-xs text-xs text-[#433878]/75">
          View separate risk fields, sanitized evidence, developer remediation checklist, and verification steps here.
        </p>
      </GlassCard>
    );
  }

  const checklist = finding.remediation_checklist || [];
  const completedCount = checklist.filter((_, idx) => checkedSteps[`${finding.finding_id}:${idx}`]).length;
  const checklistPct = checklist.length > 0 ? Math.round((completedCount / checklist.length) * 100) : 0;

  return (
    <AnimatePresence mode="wait">
      <motion.div
        key={finding.finding_id}
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -4 }}
        transition={{ duration: 0.18, ease: "easeOut" }}
      >
      <GlassCard className="rounded-2xl p-5 sm:p-6">
        {/* Header */}
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-white/65 pb-4">
          <div className="min-w-0">
            <Eyebrow>{CATEGORY_LABEL[finding.category] || finding.category}</Eyebrow>
            <h4 className="mt-1 break-all font-mono text-sm font-bold text-[#1A1744]">
              {finding.finding_id}
            </h4>
          </div>
          <span className="glass-pill shrink-0 rounded-full px-2.5 py-1 text-[10px] font-bold text-[#433878]">
            {finding.status === "verified" ? "Verified" : "Requires review"}
          </span>
        </div>

        {/* 3 Separate Risk Dimension Tiles (never collapsed) */}
        <div className="mt-4 grid grid-cols-3 gap-2.5">
          <div className="glass-inset rounded-xl p-2.5 text-center">
            <div className="text-[9px] font-bold uppercase tracking-wider text-[#433878]/75">Severity</div>
            <div className="mt-1.5">
              <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-bold capitalize ${SEVERITY_BADGE_CLASS[finding.severity] || SEVERITY_BADGE_CLASS.unknown}`}>
                {finding.severity}
              </span>
            </div>
          </div>
          <div className="glass-inset rounded-xl p-2.5 text-center">
            <div className="text-[9px] font-bold uppercase tracking-wider text-[#433878]/75">Confidence</div>
            <div className="mt-1.5 text-xs font-extrabold capitalize text-[#1A1744]">{finding.confidence}</div>
          </div>
          <div className="glass-inset rounded-xl p-2.5 text-center">
            <div className="text-[9px] font-bold uppercase tracking-wider text-[#433878]/75">Priority</div>
            <div className="mt-1.5 font-mono text-xs font-extrabold text-[#1A1744]">
              {String(finding.priority).split(" ")[0]}
            </div>
          </div>
        </div>

        {/* Priority Reasoning */}
        {finding.priority_reason && (
          <div className="mt-4 rounded-xl bg-[#E0E7FF]/45 px-3.5 py-2.5 text-[11px] leading-relaxed text-[#1A1744] ring-1 ring-white/60 backdrop-blur-md">
            <strong className="font-bold">Why this priority: </strong>
            {finding.priority_reason}
          </div>
        )}

        {/* Sanitized Evidence Block */}
        <div className="mt-4">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
              Sanitized Evidence
            </span>
            <CopyButton value={finding.evidence} label="Copy evidence" />
          </div>
          <div className="glass-terminal break-words rounded-xl p-3.5 font-mono text-[11px] leading-relaxed text-[#F4F5FF]">
            {finding.evidence}
          </div>
        </div>

        {/* Remediation Summary */}
        <div className="mt-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
            Recommended Remediation
          </div>
          <p className="mt-1 text-xs leading-relaxed text-[#1A1744]">{finding.remediation}</p>
        </div>

        {/* Interactive Developer Remediation Checklist */}
        {checklist.length > 0 && (
          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
                Developer Checklist
              </span>
              <span className="glass-pill rounded-full px-2.5 py-0.5 font-mono text-[10px] font-bold text-[#1A1744] tabular-nums">
                {completedCount}/{checklist.length} done
              </span>
            </div>
            <div className="mb-2.5 h-1.5 w-full overflow-hidden rounded-full bg-white/45">
              <motion.div
                className="h-full rounded-full bg-[#1A1744]"
                initial={{ width: 0 }}
                animate={{ width: `${checklistPct}%` }}
                transition={{ duration: 0.25, ease: "easeOut" }}
              />
            </div>
            <ul className="space-y-1.5">
              {checklist.map((step, idx) => {
                const done = Boolean(checkedSteps[`${finding.finding_id}:${idx}`]);
                return (
                  <li key={idx}>
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.99 }}
                      onClick={() => onToggleStep(finding.finding_id, idx)}
                      className={`flex w-full items-start gap-2.5 rounded-xl px-3 py-2 text-left text-[11px] leading-snug transition ${
                        done
                          ? "bg-[#E0E7FF]/35 ring-1 ring-[#433878]/20"
                          : "glass-inset hover:bg-white/55"
                      }`}
                    >
                      <CheckDot checked={done} />
                      <span className={done ? "text-[#433878]/55 line-through" : "text-[#1A1744]"}>
                        {step}
                      </span>
                    </motion.button>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* Verification Steps */}
        {finding.verification_steps?.length > 0 && (
          <div className="glass-inset mt-4 rounded-xl p-3.5">
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]">
              How to Verify Fix
            </div>
            <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-[#1A1744]">
              {finding.verification_steps.map((v, idx) => (
                <li key={idx}>{v}</li>
              ))}
            </ol>
          </div>
        )}
      </GlassCard>
      </motion.div>
    </AnimatePresence>
  );
}

/* -------------------------------------------------------------------------- */
/* Live Telemetry & Evaluation Metrics Panel (ML Diagnostics Removed)         */
/* -------------------------------------------------------------------------- */

function ValidationPanel({ validation, loading, error, onRefresh }) {
  const bench = validation?.benchmark;
  const op = validation?.operational;
  const am = op?.archive_metrics;
  const archs = bench?.architectures_verified || [];
  const hasArchiveTelemetry = Boolean(am && am.archive_attempted > 0);

  return (
    <section id="metrics-section" className="mt-10 scroll-mt-24 border-t border-white/70 pt-8">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-extrabold tracking-tight text-[#1A1744]">
            Live Telemetry &amp; Evaluation Metrics
          </h2>
          <p className="mt-0.5 text-xs text-[#433878]/80">
            Real operational totals from SQLite alongside controlled-benchmark accuracy metrics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {bench?.executed_at && (
            <span className="glass-pill hidden rounded-full px-3 py-1 text-[10px] font-semibold text-[#1A1744] sm:inline-flex">
              Benchmark run: {formatTimestamp(bench.executed_at)}
            </span>
          )}
          <motion.button
            type="button"
            whileTap={{ scale: 0.96 }}
            onClick={onRefresh}
            disabled={loading}
            className="glass-pill rounded-xl px-3.5 py-1.5 text-xs font-semibold text-[#1A1744] transition hover:bg-white/75 disabled:opacity-50"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </motion.button>
        </div>
      </div>

      {error && (
        <div className="mb-4 rounded-xl bg-[#FFE4E6]/90 px-4 py-2.5 text-xs font-semibold text-[#9F1239]">
          {error}
        </div>
      )}

      {/* Real Live SQLite Metrics + Mandatory Benchmark FPR & Precision */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <GlassCard tilt className="rounded-2xl p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]/75">
            Live Extraction Rate
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-[#1A1744] tabular-nums">
            {op ? formatRate(op.extraction_success_rate) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#433878]/85 tabular-nums">
            {op ? `${op.extraction_succeeded}/${op.extraction_attempted} live scans` : "—"}
          </div>
          {bench && (
            <div className="mt-0.5 text-[10px] text-[#433878]/70 tabular-nums">
              Benchmark: {formatRate(bench.extraction_success_rate)} ({bench.extraction_succeeded}/{bench.extraction_attempted})
            </div>
          )}
        </GlassCard>

        <GlassCard tilt className="rounded-2xl p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]/75">
            Live Scan Duration
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-[#1A1744] tabular-nums">
            {op?.duration_stats?.latest_seconds != null
              ? formatDuration(op.duration_stats.latest_seconds)
              : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#433878]/85 tabular-nums">
            {op?.duration_stats?.average_seconds != null
              ? `Avg: ${formatDuration(op.duration_stats.average_seconds)}`
              : "No completed scans yet"}
          </div>
          <div className="mt-0.5 text-[10px] text-[#433878]/70 tabular-nums">
            {op?.duration_stats?.count > 0
              ? `Across ${op.duration_stats.count} scan(s)`
              : "From SQLite telemetry"}
          </div>
        </GlassCard>

        <GlassCard tilt className="rounded-2xl p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]/75">
            Live Findings
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-[#1A1744] tabular-nums">
            {op ? (op.total_findings ?? 0).toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#433878]/85 tabular-nums">
            {op ? `${op.scans_completed ?? 0} completed scan(s)` : "—"}
          </div>
          <div className="mt-0.5 text-[10px] text-[#433878]/70">Stored in SQLite</div>
        </GlassCard>

        <GlassCard tilt className="rounded-2xl p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#433878]/75">
            Benchmark FPR
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-[#1A1744] tabular-nums">
            {bench ? formatRate(bench.controlled_fpr) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#433878]/85 tabular-nums">
            {bench
              ? `TP: ${bench.true_positive_count} · FP: ${bench.false_positive_count} · TN: ${bench.controlled_true_negatives}`
              : "—"}
          </div>
          <div className="mt-0.5 text-[10px] text-[#433878]/70 tabular-nums">
            {bench ? `FP / (FP + TN) · ${bench.controlled_benign_units} benign` : "Labelled fixtures"}
          </div>
        </GlassCard>

        <GlassCard tilt variant="dark" className="col-span-2 rounded-2xl p-4 text-white lg:col-span-1">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#E0E7FF]">
            Precision
          </div>
          <div className="mt-1.5 text-2xl font-extrabold tabular-nums">
            {bench ? formatRate(bench.precision) : "—"}
          </div>
          <div className="mt-1 text-[11px] text-[#E0E7FF]/85">Formula: TP / (TP + FP)</div>
          {archs.length > 0 && (
            <div className="mt-1.5 inline-flex w-fit rounded-full bg-white/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#E0E7FF]">
              {archs.join(" · ")}
            </div>
          )}
        </GlassCard>
      </div>

      {/* Conditional Archive Operational Telemetry */}
      {hasArchiveTelemetry && (
        <GlassCard className="mt-5 rounded-2xl p-5">
          <Eyebrow>Archive Operational Telemetry</Eyebrow>
          <div className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
            <div className="glass-inset rounded-xl p-3">
              <div className="text-[10px] text-[#433878]/75">Extraction rate</div>
              <div className="mt-0.5 font-mono text-base font-bold text-[#1A1744] tabular-nums">
                {formatRate(am.archive_extraction_success_rate)} ({am.archive_completed}/{am.archive_attempted})
              </div>
            </div>
            <div className="glass-inset rounded-xl p-3">
              <div className="text-[10px] text-[#433878]/75">Discovery rate</div>
              <div className="mt-0.5 font-mono text-base font-bold text-[#1A1744] tabular-nums">
                {formatRate(am.firmware_discovery_success_rate)}
              </div>
            </div>
            <div className="glass-inset rounded-xl p-3">
              <div className="text-[10px] text-[#433878]/75">Security rejections</div>
              <div className="mt-0.5 font-mono text-base font-bold text-[#9F1239] tabular-nums">
                {am.archive_security_rejected}
              </div>
            </div>
            <div className="glass-inset rounded-xl p-3">
              <div className="text-[10px] text-[#433878]/75">Unsupported / failed</div>
              <div className="mt-0.5 font-mono text-base font-bold text-[#1A1744] tabular-nums">
                {(am.archive_unsupported ?? 0) + (am.archive_failed ?? 0)}
              </div>
            </div>
          </div>
        </GlassCard>
      )}
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Main IronRoot Dashboard                                                    */
/* -------------------------------------------------------------------------- */

export default function Dashboard() {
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
  const [priorityFilter, setPriorityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [checkedSteps, setCheckedSteps] = useState({});
  const [hoveredInvLabel, setHoveredInvLabel] = useState(null);

  const overviewRef = useRef(null);
  const chartsRef = useRef(null);
  const workbenchRef = useRef(null);

  const loadBootstrap = useCallback(async () => {
    setValLoading(true);
    setValError("");
    setConnError("");
    try {
      const [, v] = await Promise.all([fetchHealth(), fetchValidationMetrics()]);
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
    setPriorityFilter("");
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
    setPriorityFilter("");
    setStatusFilter("");
    setSearchQuery("");
    setHoveredInvLabel(null);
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
      if (priorityFilter && !String(f.priority || "").startsWith(priorityFilter)) return false;
      if (statusFilter && f.status !== statusFilter) return false;
      if (q) {
        const hay = `${f.finding_id} ${f.category} ${f.severity} ${f.confidence} ${f.priority} ${f.evidence} ${f.remediation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, activeTab, activeSeverity, priorityFilter, statusFilter, searchQuery]);

  // Keep right-side inspector populated automatically when filtered findings exist.
  useEffect(() => {
    if (filteredFindings.length === 0) {
      setSelectedFindingId(null);
    } else if (!filteredFindings.some((f) => f.finding_id === selectedFindingId)) {
      setSelectedFindingId(filteredFindings[0].finding_id);
    }
  }, [filteredFindings, selectedFindingId]);

  // Arrow-key navigation inside the findings list.
  useEffect(() => {
    if (filteredFindings.length === 0) return undefined;
    function onKeyDown(e) {
      const tag = document.activeElement?.tagName;
      if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") return;
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      e.preventDefault();
      const idx = filteredFindings.findIndex((f) => f.finding_id === selectedFindingId);
      const nextIdx =
        e.key === "ArrowDown"
          ? Math.min(filteredFindings.length - 1, idx < 0 ? 0 : idx + 1)
          : Math.max(0, idx <= 0 ? 0 : idx - 1);
      setSelectedFindingId(filteredFindings[nextIdx].finding_id);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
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

  const liveOp = validation?.operational;
  const extractionRateNum =
    typeof liveOp?.extraction_success_rate === "number"
      ? Math.round(liveOp.extraction_success_rate * 100)
      : null;

  const extractionRateData = useMemo(
    () =>
      extractionRateNum !== null
        ? [
            { name: "Succeeded", value: extractionRateNum },
            { name: "Gap", value: 100 - extractionRateNum },
          ]
        : [
            { name: "Succeeded", value: 0 },
            { name: "Gap", value: 100 },
          ],
    [extractionRateNum]
  );

  const stDisplay = STATUS_DISPLAY[scan?.status] || STATUS_DISPLAY.queued;
  const invTotal = scan?.inventory_summary?.total ?? 0;
  const invSegments = [
    { label: "Bin", full: "Binaries", count: scan?.inventory_summary?.binary ?? 0, color: "#1E1B4B" },
    { label: "Cfg", full: "Config / Text", count: scan?.inventory_summary?.config_text ?? 0, color: "#4338CA" },
    { label: "Lib", full: "Libraries", count: scan?.inventory_summary?.library ?? 0, color: "#7C3AED" },
    { label: "Web", full: "Web Resources", count: scan?.inventory_summary?.web_resource ?? 0, color: "#0EA5E9" },
    { label: "Other", full: "Other Files", count: scan?.inventory_summary?.other ?? 0, color: "#C7D2FE" },
  ];
  const activeInvSeg = invSegments.find((s) => s.label === hoveredInvLabel) || null;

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

  function jumpToSeverity(sev) {
    setActiveSeverity((prev) => (prev === sev ? null : sev));
    workbenchRef.current?.scrollIntoView({ behavior: "smooth" });
  }

  function handleStageBarClick(data) {
    const stageName = data?.activeLabel || data?.stage;
    const tabId = STAGE_TO_TAB[stageName];
    if (!tabId) return;
    setActiveTab((prev) => (prev === tabId ? "all" : tabId));
    workbenchRef.current?.scrollIntoView({ behavior: "smooth" });
  }

  function scrollToSection(id) {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
  }

  return (
    <div className="relative min-h-screen text-[#1A1744]">
      <AmbientGlassBackdrop />

      {/* Floating Transparent Glass Header */}
      <div className="sticky top-3 z-30 mx-auto max-w-[1440px] px-4 sm:px-6 lg:px-8">
        <header className="glass-nav flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-2.5 sm:px-5">
          <div className="flex items-center gap-3">
            <motion.img
              src={ironrootLogo}
              alt="IronRoot logo"
              whileHover={{ rotate: -4, scale: 1.06 }}
              transition={{ type: "spring", stiffness: 360, damping: 20 }}
              className="h-10 w-10 cursor-pointer rounded-xl object-cover shadow-[0_6px_18px_rgba(79,70,229,0.28)] ring-1 ring-white/75"
            />
            <div>
              <div className="text-base font-extrabold leading-tight tracking-tight text-[#1A1744]">
                IronRoot
              </div>
              <div className="text-[11px] font-medium text-[#433878]/75">
                Static Firmware Security
              </div>
            </div>
          </div>

          {/* Interactive Section Jump Pills */}
          {scan && RESULTS_STATUSES.has(scan.status) && (
            <nav aria-label="Dashboard sections" className="hidden items-center gap-1 rounded-xl bg-white/30 p-1 ring-1 ring-white/60 md:flex">
              {[
                { id: "overview-section", label: "Overview" },
                { id: "charts-section", label: "Charts" },
                { id: "findings-workbench", label: "Findings" },
                { id: "metrics-section", label: "Metrics" },
              ].map((navItem) => (
                <button
                  key={navItem.id}
                  type="button"
                  onClick={() => scrollToSection(navItem.id)}
                  className="rounded-lg px-3 py-1 text-[11px] font-semibold text-[#433878] transition hover:bg-white/65 hover:text-[#1A1744]"
                >
                  {navItem.label}
                </button>
              ))}
            </nav>
          )}

          <div className="flex flex-wrap items-center gap-2">
            {scan && (
              <motion.button
                type="button"
                whileTap={{ scale: 0.96 }}
                onClick={handleReset}
                className="glass-pill rounded-xl px-3.5 py-1.5 text-xs font-semibold text-[#1A1744] transition hover:bg-white/80"
              >
                New Scan
              </motion.button>
            )}
            <span className="glass-pill inline-flex items-center gap-2 rounded-full bg-[#E0E7FF]/65 px-3.5 py-1.5 text-xs font-semibold text-[#1A1744]">
              <motion.span
                className="h-2 w-2 rounded-full bg-[#433878]"
                animate={{ opacity: [1, 0.4, 1], scale: [1, 1.18, 1] }}
                transition={{ duration: 2, repeat: Infinity, ease: "easeInOut" }}
              />
              Safe Static Mode
            </span>
          </div>
        </header>
      </div>

      <main className="mx-auto max-w-[1440px] px-4 py-7 sm:px-6 lg:px-8">
        {/* Backend Connectivity Alert */}
        {connError && (
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-[#FFE4E6]/85 px-5 py-3.5 text-xs text-[#9F1239] ring-1 ring-[#F43F5E]/60 backdrop-blur-xl">
            <span>
              <strong>Backend connectivity issue:</strong> {connError}
            </span>
            <button
              type="button"
              onClick={loadBootstrap}
              className="btn-aurora rounded-xl px-3.5 py-1.5 font-semibold"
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
          />
        ) : (
          <div className="space-y-6">
            {/* Active Scan Header + Visual 5-Step Pipeline Stepper */}
            <div id="overview-section" ref={overviewRef} className="scroll-mt-24">
            <GlassCard as="section" className="rounded-2xl p-5 sm:p-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <Eyebrow>Scan Target</Eyebrow>
                    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase backdrop-blur-md ${stDisplay.pill}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${stDisplay.dot}`} />
                      {stDisplay.label}
                    </span>
                  </div>
                  <h2 className="mt-1.5 break-all font-mono text-lg font-bold text-[#1A1744]">
                    {scan.filename}
                  </h2>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-[#433878]">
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
                  <p className="mt-2 text-xs font-medium text-[#1A1744]">{scan.stage_message}</p>
                </div>

                <div className="flex flex-col items-end gap-2">
                  <span className="glass-inset rounded-xl px-3.5 py-1.5 font-mono text-lg font-extrabold text-[#1A1744] tabular-nums">
                    {scan.progress}%
                  </span>
                  {RESULTS_STATUSES.has(scan.status) && (
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.96 }}
                      onClick={() => workbenchRef.current?.scrollIntoView({ behavior: "smooth" })}
                      className="btn-aurora rounded-xl px-3.5 py-1.5 text-[11px] font-semibold"
                    >
                      Jump to Findings ↓
                    </motion.button>
                  )}
                </div>
              </div>

              <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-white/45 ring-1 ring-white/60">
                <motion.div
                  className={`h-full rounded-full ${
                    scan.status === "failed"
                      ? "bg-[#F43F5E]"
                      : scan.progress < 100
                      ? "progress-sheen bg-gradient-to-r from-[#4F46E5] via-[#7C3AED] to-[#06B6D4]"
                      : "bg-gradient-to-r from-[#4F46E5] via-[#7C3AED] to-[#06B6D4]"
                  }`}
                  initial={{ width: 0 }}
                  animate={{ width: `${Math.min(100, Math.max(0, scan.progress))}%` }}
                  transition={{ duration: 0.35, ease: "easeOut" }}
                />
              </div>

              <PipelineStepper scan={scan} />
            </GlassCard>
            </div>

            {/* 4 Interactive Thick Glass KPI Summary Cards (3D tilt + spotlight) */}
            <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {/* 1. Interactive File Inventory */}
              <GlassCard tilt className="rounded-2xl p-5">
                <div className="flex flex-1 flex-col justify-between">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <Eyebrow>File Inventory</Eyebrow>
                    <div className="mt-2 flex items-baseline gap-2">
                      <span className="text-3xl font-extrabold text-[#1A1744] tabular-nums">
                        <CountUp value={invTotal} />
                      </span>
                      <span className="text-xs text-[#433878]/75">extracted</span>
                    </div>
                  </div>
                  {activeInvSeg && invTotal > 0 && (
                    <span className="glass-pill rounded-full px-2 py-0.5 font-mono text-[10px] font-bold text-[#1A1744] tabular-nums">
                      {activeInvSeg.full}: {Math.round((activeInvSeg.count / invTotal) * 100)}%
                    </span>
                  )}
                </div>
                <div className="mt-4">
                  <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-white/45 ring-1 ring-white/50">
                    {invTotal > 0 &&
                      invSegments.map((seg) =>
                        seg.count > 0 ? (
                          <div
                            key={seg.label}
                            title={`${seg.full}: ${seg.count}`}
                            onMouseEnter={() => setHoveredInvLabel(seg.label)}
                            onMouseLeave={() => setHoveredInvLabel(null)}
                            className="cursor-pointer transition-opacity"
                            style={{
                              width: `${(seg.count / invTotal) * 100}%`,
                              backgroundColor: seg.color,
                              opacity: !hoveredInvLabel || hoveredInvLabel === seg.label ? 1 : 0.35,
                            }}
                          />
                        ) : null
                      )}
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-x-2.5 gap-y-1 text-[11px] text-[#433878] tabular-nums">
                    {invSegments.map((seg) => (
                      <button
                        key={seg.label}
                        type="button"
                        onMouseEnter={() => setHoveredInvLabel(seg.label)}
                        onMouseLeave={() => setHoveredInvLabel(null)}
                        className={`inline-flex items-center gap-1 rounded-md px-1 py-0.5 transition ${
                          hoveredInvLabel === seg.label ? "bg-white/60 text-[#1A1744]" : ""
                        }`}
                      >
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: seg.color }} />
                        {seg.label}: <strong className="text-[#1A1744]">{seg.count}</strong>
                      </button>
                    ))}
                  </div>
                </div>
                </div>
              </GlassCard>

              {/* 2. Isolation & Duration */}
              <GlassCard tilt className="rounded-2xl p-5">
                <div className="flex flex-1 flex-col justify-between">
                <Eyebrow>Isolation &amp; Timing</Eyebrow>
                <div className="my-2 flex items-center gap-3">
                  <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl bg-[#1A1744] text-white shadow-sm">
                    <svg className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                      <rect x="4" y="11" width="16" height="10" rx="2" />
                      <path d="M8 11V7a4 4 0 018 0v4" />
                    </svg>
                  </div>
                  <div>
                    <div className="text-sm font-extrabold text-[#1A1744]">
                      {scan.isolation_mode === "docker_isolated" || scan.archive_metadata?.isolation_mode === "docker_isolated"
                        ? "Docker Isolated"
                        : scan.isolation_mode?.startsWith("unisolated_")
                        ? "Unisolated Dev Mode"
                        : "Pending"}
                    </div>
                    <div className="font-mono text-[11px] text-[#433878]/80">
                      {scan.extractor_engine || "Static analysis only"}
                    </div>
                  </div>
                </div>
                <div className="flex items-center justify-between border-t border-white/60 pt-2.5 text-xs">
                  <span className="text-[#433878]/75">Elapsed duration</span>
                  <span className="font-mono font-bold text-[#1A1744] tabular-nums">
                    {formatDuration(scan.duration_seconds)}
                  </span>
                </div>
                </div>
              </GlassCard>

              {/* 3. Findings Summary with Clickable Severity Quick-Filters */}
              <GlassCard tilt className="rounded-2xl p-5">
                <div className="flex flex-1 flex-col justify-between">
                <div>
                  <Eyebrow>Findings Discovered</Eyebrow>
                  <div className="mt-2 flex items-baseline gap-2">
                    <span className="text-3xl font-extrabold text-[#1A1744] tabular-nums">
                      {totalFindings !== null ? <CountUp value={totalFindings} /> : "—"}
                    </span>
                    <span className="text-xs text-[#433878]/75">
                      {totalFindings !== null ? "total items" : "unavailable"}
                    </span>
                  </div>
                </div>
                {totalFindings !== null ? (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => jumpToSeverity("critical")}
                      className="rounded-full bg-[#FCE7F3]/90 px-2.5 py-0.5 text-[11px] font-bold text-[#831843] ring-1 ring-[#BE185D]/35 transition hover:scale-105 tabular-nums"
                    >
                      {severityCounts.critical || 0} Critical
                    </button>
                    <button
                      type="button"
                      onClick={() => jumpToSeverity("high")}
                      className="rounded-full bg-[#EDE9FE]/90 px-2.5 py-0.5 text-[11px] font-bold text-[#4C1D95] ring-1 ring-[#7C3AED]/35 transition hover:scale-105 tabular-nums"
                    >
                      {severityCounts.high || 0} High
                    </button>
                    <button
                      type="button"
                      onClick={() => jumpToSeverity("medium")}
                      className="rounded-full bg-[#E0E7FF]/90 px-2.5 py-0.5 text-[11px] font-bold text-[#1E1B4B] ring-1 ring-[#4338CA]/30 transition hover:scale-105 tabular-nums"
                    >
                      {severityCounts.medium || 0} Med
                    </button>
                  </div>
                ) : (
                  <p className="mt-3 text-[11px] text-[#433878]/75">
                    Hidden so failures never look like zero vulnerabilities.
                  </p>
                )}
                </div>
              </GlassCard>

              {/* 4. Dark Glass Prism Live Extraction Rate Donut */}
              <GlassCard tilt variant="dark" className="rounded-2xl p-5 text-white">
                <div className="flex flex-1 items-center justify-between gap-4">
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-[0.12em] text-[#E0E7FF]">
                    Live Extraction Rate
                  </div>
                  <div className="mt-1 text-3xl font-extrabold tabular-nums">
                    {extractionRateNum !== null ? `${extractionRateNum}%` : "N/A"}
                  </div>
                  <div className="mt-1 text-[11px] text-[#E0E7FF]/80 tabular-nums">
                    {liveOp ? `${liveOp.extraction_succeeded}/${liveOp.extraction_attempted} live scans` : "SQLite telemetry"}
                  </div>
                </div>
                <div className="relative h-[88px] w-[88px] shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <defs>
                        <linearGradient id="donutAuroraGrad" x1="0" y1="0" x2="1" y2="1">
                          <stop offset="0%" stopColor="#38BDF8" />
                          <stop offset="100%" stopColor="#C4B5FD" />
                        </linearGradient>
                      </defs>
                      <Pie
                        data={extractionRateData}
                        dataKey="value"
                        innerRadius={30}
                        outerRadius={41}
                        startAngle={90}
                        endAngle={-270}
                        stroke="none"
                      >
                        <Cell fill="url(#donutAuroraGrad)" />
                        <Cell fill="rgba(224,231,255,0.16)" />
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                </div>
              </GlassCard>
            </section>

            {pollError && (
              <div className="rounded-2xl bg-[#FFE4E6]/85 px-4 py-3 text-xs font-semibold text-[#9F1239] ring-1 ring-[#F43F5E]/60 backdrop-blur-md">
                {pollError}
              </div>
            )}

            {/* Archive & Selected Firmware Metadata */}
            {scan.archive_metadata && (
              <div className="grid gap-4 md:grid-cols-2">
                <GlassCard className="rounded-2xl p-5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Eyebrow>Original Uploaded Archive</Eyebrow>
                    <div className="flex gap-1.5">
                      <span className="rounded-full bg-[#E0E7FF]/85 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase text-[#1A1744]">
                        {scan.archive_metadata.detected_format}
                      </span>
                      {scan.archive_metadata.security_rejected && (
                        <span className="rounded-full bg-[#FFE4E6]/90 px-2.5 py-0.5 text-[10px] font-bold text-[#9F1239]">
                          Security Rejection
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="mt-2.5 grid grid-cols-2 gap-1.5 text-[11px] text-[#433878]">
                    <span>Compressed: <strong className="text-[#1A1744]">{formatBytes(scan.archive_metadata.compressed_size)}</strong></span>
                    <span>Extracted: <strong className="text-[#1A1744]">{formatBytes(scan.archive_metadata.actual_extracted_size)}</strong></span>
                    <span>Entries: <strong className="text-[#1A1744]">{scan.archive_metadata.entries_count ?? "—"}</strong></span>
                    <span>Candidates: <strong className="text-[#1A1744]">{scan.archive_metadata.candidate_count ?? "—"}</strong></span>
                  </div>
                  <div className="mt-2 break-all font-mono text-[10px] text-[#433878]/75">
                    Archive SHA-256: {scan.archive_metadata.archive_sha256}
                  </div>
                </GlassCard>

                {scan.firmware_metadata && (
                  <GlassCard className="rounded-2xl p-5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Eyebrow>Selected Firmware Image</Eyebrow>
                      <span className="rounded-full bg-[#E0E7FF]/85 px-2.5 py-0.5 font-mono text-[10px] font-bold text-[#1A1744]">
                        {scan.firmware_metadata.detected_format}
                      </span>
                    </div>
                    <div className="mt-2.5 space-y-1 text-[11px] text-[#433878]">
                      <div className="break-all">
                        File: <strong className="font-mono text-[#1A1744]">{scan.firmware_metadata.filename}</strong> ({formatBytes(scan.firmware_metadata.file_size)})
                      </div>
                      {scan.firmware_metadata.relative_archive_path && (
                        <div className="break-all font-mono text-[10px]">
                          Archive path: {scan.firmware_metadata.relative_archive_path}
                        </div>
                      )}
                      <div className="break-all font-mono text-[10px] text-[#433878]/75">
                        Firmware SHA-256: {scan.firmware_metadata.sha256}
                      </div>
                    </div>
                  </GlassCard>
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
              <GlassCard className="rounded-2xl p-6 text-center">
                <h3 className="text-base font-bold text-[#1A1744]">Unsupported Firmware or Archive</h3>
                <p className="mx-auto mt-1.5 max-w-xl text-xs leading-relaxed text-[#433878]">
                  {scan.error_message ||
                    "No supported router filesystem (SquashFS, JFFS2, CPIO) or valid firmware candidate was discovered. An unsupported scan never implies zero vulnerabilities."}
                </p>
              </GlassCard>
            )}

            {scan.status === "failed" && (
              <div className="rounded-2xl bg-[#FFE4E6]/85 p-6 ring-1 ring-[#F43F5E]/60 backdrop-blur-xl">
                <h3 className="text-base font-bold text-[#9F1239]">Assessment Failed</h3>
                <p className="mt-1 text-xs text-[#9F1239]">
                  Finding counts are intentionally hidden because the assessment did not finish. A failed scan never indicates zero vulnerabilities.
                </p>
                {scan.error_message && (
                  <p className="mt-3 rounded-xl bg-white/75 px-3.5 py-2.5 font-mono text-[11px] text-[#9F1239]">
                    {scan.error_message}
                  </p>
                )}
                {scan.failed_stages?.length > 0 && (
                  <ul className="mt-3 list-disc space-y-1 pl-5 font-mono text-[11px] text-[#9F1239]">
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
                  <div className="rounded-2xl bg-[#FFEDD5]/85 px-5 py-3.5 text-xs text-[#9A3412] ring-1 ring-[#FB923C]/60 backdrop-blur-xl">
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

                {/* Visual Overview Row: Unified Rings+Legend | Interactive Stacked Bar Chart */}
                <section id="charts-section" ref={chartsRef} className="grid scroll-mt-24 grid-cols-1 gap-5 lg:grid-cols-12">
                  <div className="lg:col-span-5">
                    <SeverityDistributionCard
                      counts={severityCounts}
                      activeSeverity={activeSeverity}
                      onToggleSeverity={(s) => setActiveSeverity((prev) => (prev === s ? null : s))}
                    />
                  </div>

                  <GlassCard className="rounded-2xl p-6 lg:col-span-7">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <Eyebrow>Scanner Coverage</Eyebrow>
                        <h3 className="mt-1 text-base font-extrabold text-[#1A1744]">
                          Findings by scanning stage
                        </h3>
                        <p className="text-xs text-[#433878]/75">
                          Top active bucket: <strong className="text-[#1A1744]">{priorityHeadline}</strong> · Click any bar to filter
                        </p>
                      </div>
                      <div className="glass-inset flex flex-wrap items-center gap-3 rounded-xl px-3 py-1.5 text-[10px] font-semibold text-[#1A1744]">
                        {[
                          { label: "Critical", color: "#BE185D" },
                          { label: "High", color: "#7C3AED" },
                          { label: "Medium", color: "#4338CA" },
                          { label: "Low / Unk", color: "#0EA5E9" },
                        ].map((item) => (
                          <span key={item.label} className="inline-flex items-center gap-1.5">
                            <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: item.color }} />
                            {item.label}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="mt-5 h-[225px] w-full flex-1">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={stageChartData}
                          margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
                          barCategoryGap="26%"
                          onClick={handleStageBarClick}
                          style={{ cursor: "pointer" }}
                        >
                          <defs>
                            <linearGradient id="barGradCritical" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#E11D74" />
                              <stop offset="100%" stopColor="#BE185D" />
                            </linearGradient>
                            <linearGradient id="barGradHigh" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#9333EA" />
                              <stop offset="100%" stopColor="#7C3AED" />
                            </linearGradient>
                            <linearGradient id="barGradMedium" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#6366F1" />
                              <stop offset="100%" stopColor="#4338CA" />
                            </linearGradient>
                            <linearGradient id="barGradLow" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#38BDF8" />
                              <stop offset="100%" stopColor="#0284C7" />
                            </linearGradient>
                          </defs>
                          <CartesianGrid stroke="rgba(79,70,229,0.14)" strokeDasharray="3 3" vertical={false} />
                          <XAxis dataKey="stage" axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#1A1744", fontWeight: 700 }} />
                          <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fontSize: 11, fill: "#433878" }} />
                          <Tooltip cursor={{ fill: "rgba(224,231,255,0.38)" }} content={<StageChartTooltip />} />
                          <Bar dataKey="critical" stackId="s" name="Critical" fill="url(#barGradCritical)" isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="high" stackId="s" name="High" fill="url(#barGradHigh)" isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="medium" stackId="s" name="Medium" fill="url(#barGradMedium)" isAnimationActive={false} shape={<AnimatedBarShape />} />
                          <Bar dataKey="low_unknown" stackId="s" name="Low / Unknown" fill="url(#barGradLow)" radius={[6, 6, 0, 0]} isAnimationActive={false} shape={<AnimatedBarShape />} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </GlassCard>
                </section>

                {/* Interactive Master-Detail Findings Workbench */}
                <section id="findings-workbench" ref={workbenchRef} className="scroll-mt-24">
                  <div className="mb-3.5">
                    <Eyebrow>Findings &amp; Remediation Workbench</Eyebrow>
                    <h2 className="mt-1 text-lg font-extrabold tracking-tight text-[#1A1744]">
                      Inspect Evidence &amp; Developer Checklists
                    </h2>
                  </div>

                  {/* Frosted Glass Filter Bar with Sliding Tabs */}
                  <GlassCard className="rounded-2xl p-4">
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
                                active ? "text-white" : "text-[#433878] hover:bg-white/45 hover:text-[#1A1744]"
                              }`}
                            >
                              {active && (
                                <motion.span
                                  layoutId="activeModuleTab"
                                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                                  className="btn-aurora absolute inset-0 -z-10 rounded-xl"
                                />
                              )}
                              {tab.label}
                              <span
                                className={`ml-1.5 rounded-full px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                                  active ? "bg-white/18 text-[#E0E7FF]" : "bg-[#E0E7FF]/75 text-[#1A1744]"
                                }`}
                              >
                                {tabCounts[tab.id] ?? 0}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {/* Priority Quick-Filter Pills */}
                        <div className="glass-inset inline-flex items-center gap-0.5 rounded-xl p-0.5">
                          {PRIORITY_FILTERS.map((p) => {
                            const selected = priorityFilter === p;
                            return (
                              <button
                                key={p || "all"}
                                type="button"
                                onClick={() => setPriorityFilter(p)}
                                className={`rounded-lg px-2 py-1 font-mono text-[10px] font-bold transition ${
                                  selected
                                    ? "bg-[#1A1744] text-white"
                                    : "text-[#433878] hover:bg-white/55"
                                }`}
                              >
                                {p || "All"}
                              </button>
                            );
                          })}
                        </div>

                        <div className="relative w-full sm:w-52">
                          <input
                            type="text"
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            placeholder="Search ID, file, CVE…"
                            className="glass-inset w-full rounded-xl py-1.5 pl-3.5 pr-7 text-xs text-[#1A1744] placeholder-[#433878]/50 outline-none focus:bg-white/65 focus:ring-1 focus:ring-[#433878]"
                          />
                          {searchQuery && (
                            <button
                              type="button"
                              onClick={() => setSearchQuery("")}
                              aria-label="Clear search"
                              className="absolute right-2 top-1/2 flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded-full bg-[#E0E7FF] text-[10px] font-bold text-[#1A1744]"
                            >
                              ×
                            </button>
                          )}
                        </div>

                        <select
                          aria-label="Filter verification status"
                          value={statusFilter}
                          onChange={(e) => setStatusFilter(e.target.value)}
                          className="glass-inset rounded-xl px-3 py-1.5 text-xs font-medium text-[#1A1744] outline-none"
                        >
                          <option value="">All statuses</option>
                          <option value="requires_review">Requires review</option>
                          <option value="verified">Verified</option>
                        </select>

                        {activeSeverity && (
                          <button
                            type="button"
                            onClick={() => setActiveSeverity(null)}
                            className="rounded-full bg-[#1A1744] px-2.5 py-1 text-[10px] font-bold capitalize text-white"
                          >
                            {activeSeverity} ×
                          </button>
                        )}
                      </div>
                    </div>
                  </GlassCard>

                  {/* Master-Detail Split Grid */}
                  <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-12">
                    {/* Left: Scannable Translucent Findings List */}
                    <GlassCard className="overflow-hidden rounded-2xl lg:col-span-6 xl:col-span-7">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/65 px-5 py-3 text-xs">
                        <span className="font-bold text-[#1A1744] tabular-nums">
                          Showing {filteredFindings.length} of {findings.length} findings
                        </span>
                        <span className="glass-pill hidden rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#433878] sm:inline-flex">
                          ↑↓ Keys to navigate
                        </span>
                      </div>

                      <AnimatePresence mode="wait">
                        <motion.div
                          key={`${activeTab}-${activeSeverity || "all"}-${priorityFilter || "all"}-${statusFilter}`}
                          initial={{ opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={{ opacity: 0 }}
                          transition={{ duration: 0.16, ease: "easeOut" }}
                        >
                          {filteredFindings.length === 0 ? (
                            <div className="px-6 py-14 text-center text-xs text-[#433878]">
                              No findings match the current filters.
                            </div>
                          ) : (
                            <ul className="max-h-[680px] divide-y divide-white/55 overflow-y-auto">
                              {filteredFindings.map((f) => {
                                const selected = selectedFindingId === f.finding_id;
                                return (
                                  <li key={f.finding_id}>
                                    <button
                                      type="button"
                                      onClick={() => setSelectedFindingId(f.finding_id)}
                                      className={`relative w-full px-5 py-4 text-left transition ${
                                        selected ? "bg-[#E0E7FF]/42" : "hover:bg-white/38"
                                      }`}
                                    >
                                      {selected && (
                                        <motion.span
                                          layoutId="selectedFindingAccent"
                                          transition={{ type: "spring", stiffness: 420, damping: 32 }}
                                          className="absolute inset-y-0 left-0 w-1 rounded-r bg-[#1A1744]"
                                        />
                                      )}
                                      <div className="flex flex-wrap items-center gap-2">
                                        <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${SEVERITY_BADGE_CLASS[f.severity] || SEVERITY_BADGE_CLASS.unknown}`}>
                                          {f.severity}
                                        </span>
                                        <span className="glass-pill rounded-md px-2 py-0.5 font-mono text-[10px] font-bold text-[#1A1744]">
                                          {String(f.priority).split(" ")[0]}
                                        </span>
                                        <span className="text-[11px] font-semibold text-[#433878]">
                                          {CATEGORY_LABEL[f.category] || f.category}
                                        </span>
                                        <span className="ml-auto text-[10px] font-medium capitalize text-[#433878]/75">
                                          conf: {f.confidence}
                                        </span>
                                      </div>
                                      <p className="mt-2 line-clamp-2 font-mono text-[11px] leading-relaxed text-[#1A1744]">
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
                    </GlassCard>

                    {/* Right: Sticky Glass Inspector */}
                    <div className="lg:col-span-6 xl:col-span-5">
                      <div className="lg:sticky lg:top-24">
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

        {/* Always-Visible Live Telemetry & Evaluation Metrics */}
        <ValidationPanel
          validation={validation}
          loading={valLoading}
          error={valError}
          onRefresh={loadValidation}
        />
      </main>
    </div>
  );
}
