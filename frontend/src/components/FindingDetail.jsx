import React from "react";

export default function FindingDetail({ finding }) {
  if (!finding) {
    return (
      <aside className="glass-panel lg:sticky lg:top-24 p-6 text-center">
        <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-2xl border border-white/85 bg-white/75 text-slate-400 shadow-sm">
          <svg
            className="h-5 w-5"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" />
            <path d="M14 2v6h6M8 13h8M8 17h5" />
          </svg>
        </div>
        <p className="text-sm leading-relaxed text-slate-600">
          Select a finding to inspect sanitized evidence, separate risk fields, and remediation
          guidance.
        </p>
      </aside>
    );
  }

  return (
    <aside className="glass-panel lg:sticky lg:top-24 p-5">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-bold text-slate-900">Finding Detail</h3>
          <p className="mt-0.5 truncate font-mono text-xs text-slate-500">{finding.finding_id}</p>
        </div>
        <span className="shrink-0 rounded-full border border-slate-200/85 bg-white/75 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600">
          {finding.status}
        </span>
      </div>

      <dl className="mt-4 grid grid-cols-3 gap-2.5">
        <div className="glass-card p-2.5">
          <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
            Severity
          </dt>
          <dd className="mt-0.5 text-sm font-bold capitalize text-slate-900">
            {finding.severity}
          </dd>
        </div>
        <div className="glass-card p-2.5">
          <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
            Confidence
          </dt>
          <dd className="mt-0.5 text-sm font-bold capitalize text-slate-900">
            {finding.confidence}
          </dd>
        </div>
        <div className="glass-card p-2.5">
          <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
            Priority
          </dt>
          <dd className="mt-0.5 text-sm font-bold text-indigo-600">{String(finding.priority)}</dd>
        </div>
      </dl>

      <div className="mt-4">
        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
          Category
        </h4>
        <span className="mt-1.5 inline-block rounded-lg border border-indigo-200/75 bg-indigo-50/75 px-2.5 py-1 font-mono text-xs font-medium text-indigo-700">
          {finding.category}
        </span>
      </div>

      <div className="mt-4">
        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
          Sanitized Evidence
        </h4>
        <pre className="glass-inset mt-1.5 overflow-x-auto whitespace-pre-wrap p-3 font-mono text-xs text-slate-800">
          {finding.evidence}
        </pre>
      </div>

      <div className="mt-4">
        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
          Remediation
        </h4>
        <p className="mt-1.5 rounded-xl border border-emerald-200/75 bg-emerald-50/60 p-3 text-sm leading-relaxed text-slate-700">
          {finding.remediation}
        </p>
      </div>
    </aside>
  );
}
