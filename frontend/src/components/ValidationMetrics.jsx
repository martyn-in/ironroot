import React from "react";

function formatRate(rate) {
  if (rate === "N/A" || rate === null || rate === undefined) return "N/A";
  return `${(Number(rate) * 100).toFixed(1)}%`;
}

const ML_STRATEGY_LABELS = [
  { key: "ml_isolation_forest", label: "Isolation Forest (ML)", highlight: true },
  { key: "baseline_file_size", label: "Size-Only Baseline", highlight: false },
  { key: "baseline_alphabetical", label: "Alphabetical Baseline", highlight: false },
  { key: "baseline_random_expected", label: "Random Baseline (Exp.)", highlight: false },
];

export default function ValidationMetrics({ metrics, loading, error, onRefresh }) {
  const bench = metrics?.benchmark;
  const op = metrics?.operational;
  const ml = bench?.ml_validation;
  const archs = bench?.architectures_verified || [];

  return (
    <section className="glass-panel p-5 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-bold text-slate-900">
              Validation &amp; Evaluation Metrics
            </h3>
            {archs.length > 0 && (
              <span className="rounded-full border border-indigo-200/80 bg-indigo-50/75 px-2.5 py-0.5 font-mono text-[11px] font-medium text-indigo-700">
                {archs.join(" · ")}
              </span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-slate-500">
            Controlled labelled benchmark metrics alongside unlabelled operational telemetry.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="glass-card px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-white/85 hover:text-indigo-700 disabled:opacity-50"
        >
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && (
        <div className="mt-3 rounded-xl border border-rose-300/75 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-700">
          {error}
        </div>
      )}

      <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="glass-card overflow-hidden">
          <div className="h-1 w-full bg-gradient-to-r from-emerald-400 to-teal-400" />
          <div className="p-3.5">
            <div className="text-[11px] font-medium text-slate-500">Extraction Success Rate</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
              {bench ? formatRate(bench.extraction_success_rate) : "—"}
            </div>
            {bench && (
              <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums">
                Labeled: {bench.extraction_succeeded}/{bench.extraction_attempted}
                {op
                  ? ` · Live: ${formatRate(op.extraction_success_rate)} (${op.extraction_succeeded}/${op.extraction_attempted})`
                  : ""}
              </div>
            )}
          </div>
        </div>

        <div className="glass-card overflow-hidden">
          <div className="h-1 w-full bg-gradient-to-r from-sky-400 to-indigo-400" />
          <div className="p-3.5">
            <div className="text-[11px] font-medium text-slate-500">True-Positive Count</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
              {bench ? bench.true_positive_count : "—"}
            </div>
            {bench && (
              <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums">
                FP (labeled): {bench.false_positive_count} · TN (benign):{" "}
                {bench.controlled_true_negatives}
              </div>
            )}
          </div>
        </div>

        <div className="glass-card overflow-hidden">
          <div className="h-1 w-full bg-gradient-to-r from-violet-400 to-fuchsia-400" />
          <div className="p-3.5">
            <div className="text-[11px] font-medium text-slate-500">Precision / Controlled FPR</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
              {bench ? (bench.precision === "N/A" ? "N/A" : formatRate(bench.precision)) : "—"}
            </div>
            {bench && (
              <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums">
                Benchmark FPR:{" "}
                {bench.controlled_fpr === "N/A" ? "N/A" : formatRate(bench.controlled_fpr)} (
                {bench.controlled_benign_units} benign units)
              </div>
            )}
          </div>
        </div>

        <div className="glass-card overflow-hidden">
          <div className="h-1 w-full bg-gradient-to-r from-amber-400 to-orange-400" />
          <div className="p-3.5">
            <div className="text-[11px] font-medium text-slate-500">Scan Duration</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
              {bench ? `${bench.scan_duration_seconds}s` : "—"}
            </div>
            {op?.duration_stats?.average_seconds !== null &&
              op?.duration_stats?.average_seconds !== undefined && (
                <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums">
                  Live avg: {op.duration_stats.average_seconds}s · latest:{" "}
                  {op.duration_stats.latest_seconds ?? "—"}s
                </div>
              )}
          </div>
        </div>
      </div>

      {ml?.comparison && (
        <div className="glass-inset mt-4 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/70 px-3.5 py-2 text-xs">
            <span className="font-semibold text-slate-800">
              ML vs. Baseline Triage Comparison
            </span>
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              Same dataset: {ml.dataset.total_binaries} binaries ({ml.dataset.labeled_outliers}{" "}
              outliers) · Budget k={ml.dataset.review_budget_k} (
              {formatRate(ml.dataset.review_workload_fraction)})
            </span>
          </div>
          <div className="grid grid-cols-1 divide-y divide-slate-200/60 sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
            {ML_STRATEGY_LABELS.map(({ key, label, highlight }) => {
              const row = ml.comparison[key];
              if (!row) return null;
              return (
                <div
                  key={key}
                  className={`px-3.5 py-2.5 text-xs ${
                    highlight ? "bg-indigo-50/60" : ""
                  }`}
                >
                  <div
                    className={`font-semibold ${
                      highlight ? "text-indigo-800" : "text-slate-700"
                    }`}
                  >
                    {label}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-slate-600 tabular-nums">
                    <span>Recall@k: <strong className="text-slate-900">{formatRate(row.recall_at_k)}</strong></span>
                    <span>Prec@k: <strong className="text-slate-900">{row.precision_at_k === "N/A" ? "N/A" : formatRate(row.precision_at_k)}</strong></span>
                    <span>FPR@k: <strong className="text-slate-900">{row.controlled_fpr_at_k === "N/A" ? "N/A" : formatRate(row.controlled_fpr_at_k)}</strong></span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {op?.archive_metrics && op.archive_metrics.archive_attempted > 0 && (
        <div className="glass-inset mt-4 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/70 px-3.5 py-2 text-xs">
            <span className="font-semibold text-slate-800">
              Archive Preprocessing Operational Telemetry
            </span>
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              Separate from scanner accuracy metrics
            </span>
          </div>
          <div className="grid grid-cols-2 gap-3 px-3.5 py-3 text-xs sm:grid-cols-4">
            <div>
              <div className="text-[10px] font-medium uppercase text-slate-500">
                Archive Extraction Rate
              </div>
              <div className="mt-0.5 font-mono text-base font-bold text-slate-900 tabular-nums">
                {formatRate(op.archive_metrics.archive_extraction_success_rate)}
              </div>
              <div className="text-[10px] text-slate-500 tabular-nums">
                {op.archive_metrics.archive_completed}/{op.archive_metrics.archive_attempted} completed
              </div>
            </div>
            <div>
              <div className="text-[10px] font-medium uppercase text-slate-500">
                Firmware Discovery Rate
              </div>
              <div className="mt-0.5 font-mono text-base font-bold text-slate-900 tabular-nums">
                {formatRate(op.archive_metrics.firmware_discovery_success_rate)}
              </div>
              <div className="text-[10px] text-slate-500 tabular-nums">
                {op.archive_metrics.firmware_discovery_succeeded}/
                {op.archive_metrics.firmware_discovery_attempted} extracted
              </div>
            </div>
            <div>
              <div className="text-[10px] font-medium uppercase text-slate-500">
                Security Rejections
              </div>
              <div className="mt-0.5 font-mono text-base font-bold text-rose-700 tabular-nums">
                {op.archive_metrics.archive_security_rejected}
              </div>
              <div className="text-[10px] text-slate-500 tabular-nums">
                Unsupported: {op.archive_metrics.archive_unsupported} · Failed:{" "}
                {op.archive_metrics.archive_failed}
              </div>
            </div>
            <div>
              <div className="text-[10px] font-medium uppercase text-slate-500">
                Avg Preprocess Time
              </div>
              <div className="mt-0.5 font-mono text-base font-bold text-slate-900 tabular-nums">
                {op.archive_metrics.preprocessing_duration_stats?.average_seconds !== null &&
                op.archive_metrics.preprocessing_duration_stats?.average_seconds !== undefined
                  ? `${op.archive_metrics.preprocessing_duration_stats.average_seconds}s`
                  : "N/A"}
              </div>
            </div>
          </div>
          {op.archive_metrics.success_rate_by_format &&
            Object.keys(op.archive_metrics.success_rate_by_format).length > 0 && (
              <div className="flex flex-wrap gap-2 border-t border-slate-200/70 px-3.5 py-2 text-[11px] font-mono text-slate-600">
                {Object.entries(op.archive_metrics.success_rate_by_format).map(([fmt, stats]) => (
                  <span
                    key={fmt}
                    className="rounded-md border border-slate-200/80 bg-white/70 px-2 py-0.5 tabular-nums"
                  >
                    {fmt}: {formatRate(stats.success_rate)} ({stats.completed}/{stats.attempted})
                  </span>
                ))}
              </div>
            )}
        </div>
      )}

      {bench?.methodology_note && (
        <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
          {bench.methodology_note}
        </p>
      )}
    </section>
  );
}
