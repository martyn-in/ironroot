import React from "react";

function formatRate(rate) {
  if (rate === "N/A" || rate === null || rate === undefined) return "N/A";
  return `${(Number(rate) * 100).toFixed(1)}%`;
}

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
            Evaluated against the labeled firmware test set alongside live extraction telemetry.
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
                False positives (labeled): {bench.false_positive_count}
              </div>
            )}
          </div>
        </div>

        <div className="glass-card overflow-hidden">
          <div className="h-1 w-full bg-gradient-to-r from-violet-400 to-fuchsia-400" />
          <div className="p-3.5">
            <div className="text-[11px] font-medium text-slate-500">Precision TP / (TP + FP)</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-900 tabular-nums">
              {bench ? (bench.precision === "N/A" ? "N/A" : formatRate(bench.precision)) : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500">Reports N/A if zero positives</div>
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

      {ml && (
        <div className="glass-inset mt-3.5 flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs text-slate-600">
          <span className="font-semibold text-slate-800">ML Triage Benchmark (Isolation Forest)</span>
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums">
            <span>
              Outliers TP: <strong className="text-slate-900">{ml.outliers_flagged_tp}/{ml.labeled_outliers_total}</strong>
            </span>
            <span>
              Benign FP: <strong className="text-slate-900">{ml.benign_peers_flagged_fp}</strong>
            </span>
            <span>
              Precision:{" "}
              <strong className="text-slate-900">
                {ml.triage_precision === "N/A" ? "N/A" : formatRate(ml.triage_precision)}
              </strong>
            </span>
            <span>
              Review workload: <strong className="text-slate-900">{formatRate(ml.review_workload_fraction)}</strong>
            </span>
          </div>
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
