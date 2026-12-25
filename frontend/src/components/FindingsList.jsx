import React from "react";

const SEVERITY_BADGE = {
  critical: "bg-rose-500/12 text-rose-700 border-rose-300/75",
  high: "bg-orange-500/12 text-orange-700 border-orange-300/75",
  medium: "bg-amber-500/14 text-amber-800 border-amber-300/80",
  low: "bg-sky-500/12 text-sky-700 border-sky-300/75",
  unknown: "bg-slate-500/10 text-slate-700 border-slate-300/80",
};

export default function FindingsList({
  findings,
  filters,
  onFilterChange,
  selectedId,
  onSelect,
  scanStatus,
}) {
  return (
    <section className="glass-panel overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/80 bg-white/40 px-5 py-4">
        <h3 className="text-sm font-bold text-slate-900">
          Findings{" "}
          <span className="ml-1.5 rounded-full border border-slate-200/80 bg-white/75 px-2 py-0.5 font-mono text-xs font-semibold text-slate-600 tabular-nums">
            {findings.length}
          </span>
        </h3>

        <div className="flex flex-wrap gap-2">
          <select
            value={filters.severity}
            onChange={(e) => onFilterChange({ ...filters, severity: e.target.value })}
            className="glass-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="unknown">Unknown</option>
          </select>

          <select
            value={filters.category}
            onChange={(e) => onFilterChange({ ...filters, category: e.target.value })}
            className="glass-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="">All categories</option>
            <option value="secrets">Secrets</option>
            <option value="insecure_config">Insecure Config</option>
            <option value="component_cve">Component CVE</option>
            <option value="binary_analysis">Binary Analysis</option>
            <option value="yara_pattern">YARA Pattern</option>
            <option value="ml_anomaly">ML Anomaly</option>
          </select>

          <select
            value={filters.status}
            onChange={(e) => onFilterChange({ ...filters, status: e.target.value })}
            className="glass-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="">All statuses</option>
            <option value="requires_review">Requires Review</option>
            <option value="verified">Verified</option>
          </select>
        </div>
      </div>

      {findings.length === 0 ? (
        <div className="px-6 py-12 text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/85 bg-white/75 text-indigo-400 shadow-sm">
            <svg
              className="h-6 w-6"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="7" />
              <path d="M20 20l-3.5-3.5" />
            </svg>
          </div>
          <p className="text-sm font-medium text-slate-600">
            {scanStatus === "completed" || scanStatus === "partial"
              ? "No findings matched the current filters."
              : scanStatus === "unsupported"
              ? "Unsupported firmware format — no findings available."
              : scanStatus === "failed"
              ? "Scan failed — no findings available."
              : "Waiting for scan completion..."}
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-slate-200/60">
          {findings.map((finding) => {
            const isSelected = finding.finding_id === selectedId;
            const sevClass = SEVERITY_BADGE[finding.severity] || SEVERITY_BADGE.unknown;
            return (
              <li key={finding.finding_id}>
                <button
                  type="button"
                  onClick={() => onSelect(finding)}
                  className={`w-full px-5 py-4 text-left transition ${
                    isSelected
                      ? "bg-indigo-50/75 shadow-[inset_3px_0_0_#6366f1]"
                      : "hover:bg-white/60"
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${sevClass}`}
                    >
                      {finding.severity}
                    </span>
                    <span className="rounded-full border border-slate-200/85 bg-white/75 px-2.5 py-0.5 text-[11px] font-medium text-slate-600">
                      conf: {finding.confidence}
                    </span>
                    <span className="rounded-full border border-indigo-200/80 bg-indigo-50/80 px-2.5 py-0.5 text-[11px] font-medium text-indigo-700">
                      priority: {String(finding.priority)}
                    </span>
                    <span className="ml-auto font-mono text-xs text-slate-500">
                      {finding.category}
                    </span>
                  </div>
                  <p className="mt-2 truncate font-mono text-xs text-slate-700">
                    {finding.evidence}
                  </p>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
