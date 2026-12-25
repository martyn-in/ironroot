import React from "react";

const STATUS_STYLES = {
  queued: {
    pill: "border-slate-300/80 bg-slate-500/10 text-slate-700",
    dot: "bg-slate-400",
    pulse: false,
  },
  validating: {
    pill: "border-sky-300/80 bg-sky-500/12 text-sky-700",
    dot: "bg-sky-500",
    pulse: true,
  },
  archive_preprocessing: {
    pill: "border-violet-300/80 bg-violet-500/12 text-violet-700",
    dot: "bg-violet-500",
    pulse: true,
  },
  firmware_discovery: {
    pill: "border-indigo-300/80 bg-indigo-500/12 text-indigo-700",
    dot: "bg-indigo-500",
    pulse: true,
  },
  awaiting_firmware_selection: {
    pill: "border-amber-300/80 bg-amber-500/12 text-amber-800",
    dot: "bg-amber-500",
    pulse: false,
  },
  extracting: {
    pill: "border-sky-300/80 bg-sky-500/12 text-sky-700",
    dot: "bg-sky-500",
    pulse: true,
  },
  inventorying: {
    pill: "border-indigo-300/80 bg-indigo-500/12 text-indigo-700",
    dot: "bg-indigo-500",
    pulse: true,
  },
  scanning: {
    pill: "border-violet-300/80 bg-violet-500/12 text-violet-700",
    dot: "bg-violet-500",
    pulse: true,
  },
  risk_scoring: {
    pill: "border-indigo-300/80 bg-indigo-500/12 text-indigo-700",
    dot: "bg-indigo-500",
    pulse: true,
  },
  completed: {
    pill: "border-emerald-300/80 bg-emerald-500/12 text-emerald-700",
    dot: "bg-emerald-500",
    pulse: false,
  },
  partial: {
    pill: "border-amber-300/80 bg-amber-500/12 text-amber-800",
    dot: "bg-amber-500",
    pulse: false,
  },
  unsupported: {
    pill: "border-violet-300/80 bg-violet-500/12 text-violet-700",
    dot: "bg-violet-500",
    pulse: false,
  },
  failed: {
    pill: "border-rose-300/80 bg-rose-500/12 text-rose-700",
    dot: "bg-rose-500",
    pulse: false,
  },
};

const INVENTORY_ITEMS = [
  { key: "total", label: "Total Files", strip: "from-indigo-400 to-sky-400" },
  { key: "binary", label: "Binaries", strip: "from-violet-400 to-fuchsia-400" },
  { key: "config_text", label: "Config / Text", strip: "from-sky-400 to-cyan-400" },
  { key: "library", label: "Libraries", strip: "from-emerald-400 to-teal-400" },
  { key: "web_resource", label: "Web Resources", strip: "from-amber-400 to-orange-400" },
  { key: "other", label: "Other", strip: "from-slate-300 to-slate-400" },
];

export default function ScanProgress({ scan }) {
  const statusStyle = STATUS_STYLES[scan.status] || STATUS_STYLES.queued;
  const inv = scan.inventory_summary || {};
  const progressValue = Math.min(100, Math.max(0, scan.progress));

  const barGradient =
    scan.status === "failed"
      ? "from-rose-400 to-pink-500"
      : scan.status === "unsupported"
      ? "from-violet-400 to-purple-500"
      : scan.status === "partial"
      ? "from-amber-400 to-orange-400"
      : scan.status === "completed"
      ? "from-emerald-400 via-teal-400 to-sky-400"
      : "from-sky-400 via-indigo-500 to-violet-500";

  return (
    <section className="glass-panel p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="truncate font-mono text-base font-bold text-slate-900">
              {scan.filename}
            </h2>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${statusStyle.pill}`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${statusStyle.dot} ${
                  statusStyle.pulse ? "animate-pulse" : ""
                }`}
              />
              {scan.status}
            </span>
          </div>

          <p className="mt-1.5 break-all font-mono text-xs text-slate-500">
            SHA-256: <span className="text-slate-700">{scan.sha256}</span>
          </p>

          <div className="mt-2.5 flex flex-wrap gap-2 text-xs">
            <span className="rounded-lg border border-white/80 bg-white/60 px-2.5 py-1 text-slate-600 tabular-nums">
              Size: <strong className="font-semibold text-slate-800">{(scan.file_size / 1024).toFixed(1)} KB</strong>
            </span>
            {scan.device_info && (
              <span className="rounded-lg border border-white/80 bg-white/60 px-2.5 py-1 text-slate-600">
                Device: <strong className="font-semibold text-slate-800">{scan.device_info}</strong>
              </span>
            )}
            {scan.extractor_engine && (
              <span className="rounded-lg border border-indigo-200/70 bg-indigo-50/70 px-2.5 py-1 font-mono text-indigo-700">
                {scan.extractor_engine}
              </span>
            )}
            {scan.isolation_mode === "docker_isolated" && (
              <span className="rounded-lg border border-emerald-200/80 bg-emerald-50/75 px-2.5 py-1 font-semibold text-emerald-700">
                Docker Isolated
              </span>
            )}
            {scan.isolation_mode && scan.isolation_mode.startsWith("unisolated_") && (
              <span className="rounded-lg border border-amber-300/80 bg-amber-50/80 px-2.5 py-1 font-semibold text-amber-800">
                Unisolated Dev Mode (Host Process)
              </span>
            )}
            {scan.duration_seconds !== null && scan.duration_seconds !== undefined && (
              <span className="rounded-lg border border-white/80 bg-white/60 px-2.5 py-1 text-slate-600 tabular-nums">
                Duration: <strong className="font-semibold text-slate-800">{scan.duration_seconds}s</strong>
              </span>
            )}
          </div>
        </div>

        <span className="rounded-xl border border-white/85 bg-white/70 px-3.5 py-1.5 font-mono text-lg font-bold text-slate-900 tabular-nums shadow-sm">
          {progressValue}%
        </span>
      </div>

      <div className="mt-5 h-3 w-full overflow-hidden rounded-full border border-white/80 bg-slate-200/55 shadow-inner">
        <div
          className={`h-full rounded-full bg-gradient-to-r ${barGradient} transition-all duration-300 shadow-[inset_0_1px_0_rgba(255,255,255,0.5)]`}
          style={{ width: `${progressValue}%` }}
        />
      </div>

      <p className="mt-2.5 text-sm font-medium text-slate-600">{scan.stage_message}</p>

      {scan.isolation_mode && scan.isolation_mode.startsWith("unisolated_") && (
        <div className="mt-3 rounded-xl border border-amber-300/80 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-900">
          Container isolation was not active for this scan (explicitly enabled unisolated
          development mode).
        </div>
      )}

      {scan.archive_metadata && (
        <div className="glass-inset mt-4 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-slate-800">
              Archive Preprocessing Metadata
            </span>
            <div className="flex flex-wrap gap-1.5">
              <span className="rounded-full border border-violet-200/80 bg-violet-50/80 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-violet-700">
                {scan.archive_metadata.detected_format}
              </span>
              {scan.archive_metadata.security_rejected && (
                <span className="rounded-full border border-rose-300/80 bg-rose-50/90 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-700">
                  Security Rejection
                </span>
              )}
              {scan.archive_metadata.isolation_mode === "docker_isolated" && (
                <span className="rounded-full border border-emerald-200/80 bg-emerald-50/80 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700">
                  Docker Isolated
                </span>
              )}
            </div>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-600 sm:grid-cols-4">
            <span className="tabular-nums">
              Compressed:{" "}
              <strong className="text-slate-800">
                {(scan.archive_metadata.compressed_size / 1024).toFixed(1)} KB
              </strong>
            </span>
            <span className="tabular-nums">
              Extracted:{" "}
              <strong className="text-slate-800">
                {scan.archive_metadata.actual_extracted_size !== null &&
                scan.archive_metadata.actual_extracted_size !== undefined
                  ? `${(scan.archive_metadata.actual_extracted_size / 1024).toFixed(1)} KB`
                  : "—"}
              </strong>
            </span>
            <span className="tabular-nums">
              Entries:{" "}
              <strong className="text-slate-800">
                {scan.archive_metadata.entries_count ?? "—"}
              </strong>
            </span>
            <span className="tabular-nums">
              Candidates:{" "}
              <strong className="text-slate-800">
                {scan.archive_metadata.candidate_count ?? "—"}
              </strong>
            </span>
            {scan.archive_metadata.duration_seconds !== null &&
              scan.archive_metadata.duration_seconds !== undefined && (
                <span className="tabular-nums">
                  Preprocess:{" "}
                  <strong className="text-slate-800">
                    {scan.archive_metadata.duration_seconds}s
                  </strong>
                </span>
              )}
            {scan.archive_metadata.failure_reason && (
              <span className="col-span-2 font-mono text-rose-700">
                Reason: {scan.archive_metadata.failure_reason}
              </span>
            )}
          </div>
        </div>
      )}

      {scan.firmware_metadata && scan.is_archive && (
        <div className="glass-inset mt-3 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-slate-800">Selected Firmware Image</span>
            <span className="rounded-full border border-sky-200/80 bg-sky-50/80 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-700">
              {scan.firmware_metadata.detected_format}
            </span>
          </div>
          <div className="mt-1.5 space-y-0.5 font-mono text-[11px] text-slate-600">
            <div className="break-all">
              File: <strong className="text-slate-900">{scan.firmware_metadata.filename}</strong>{" "}
              ({(scan.firmware_metadata.file_size / 1024).toFixed(1)} KB)
            </div>
            {scan.firmware_metadata.relative_archive_path && (
              <div className="break-all">
                Archive path: {scan.firmware_metadata.relative_archive_path}
              </div>
            )}
            <div className="break-all">
              Firmware SHA-256: {scan.firmware_metadata.sha256}
            </div>
          </div>
        </div>
      )}

      {scan.error_message && (
        <div className="mt-3 rounded-xl border border-rose-300/75 bg-rose-500/10 px-3.5 py-2.5 text-sm font-medium text-rose-700">
          {scan.error_message}
        </div>
      )}

      <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {INVENTORY_ITEMS.map(({ key, label, strip }) => (
          <div key={key} className="glass-card overflow-hidden">
            <div className={`h-1 w-full bg-gradient-to-r ${strip}`} />
            <div className="px-3.5 py-3">
              <div className="text-[11px] font-medium text-slate-500">{label}</div>
              <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
                {inv[key] ?? 0}
              </div>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
