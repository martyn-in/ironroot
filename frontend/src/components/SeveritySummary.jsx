import React from "react";

const CARDS = [
  {
    key: "critical",
    label: "Critical",
    surface: "border-rose-200/80 bg-rose-500/[0.08]",
    dot: "bg-rose-500",
    count: "text-rose-700",
  },
  {
    key: "high",
    label: "High",
    surface: "border-orange-200/80 bg-orange-500/[0.08]",
    dot: "bg-orange-500",
    count: "text-orange-700",
  },
  {
    key: "medium",
    label: "Medium",
    surface: "border-amber-200/85 bg-amber-500/[0.10]",
    dot: "bg-amber-500",
    count: "text-amber-800",
  },
  {
    key: "low",
    label: "Low",
    surface: "border-sky-200/80 bg-sky-500/[0.08]",
    dot: "bg-sky-500",
    count: "text-sky-700",
  },
  {
    key: "unknown",
    label: "Unknown",
    surface: "border-slate-300/75 bg-slate-500/[0.07]",
    dot: "bg-slate-400",
    count: "text-slate-700",
  },
];

export default function SeveritySummary({ summary }) {
  const counts = summary || {};
  return (
    <section className="grid grid-cols-2 gap-3.5 sm:grid-cols-5">
      {CARDS.map(({ key, label, surface, dot, count }) => (
        <div
          key={key}
          className={`rounded-2xl border px-4 py-3.5 backdrop-blur-xl shadow-[0_6px_20px_rgba(15,23,42,0.05),inset_0_1px_0_rgba(255,255,255,0.85)] ${surface}`}
        >
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <span className={`h-2 w-2 rounded-full ${dot}`} />
            {label}
          </div>
          <div className={`mt-1.5 font-mono text-2xl font-bold tabular-nums ${count}`}>
            {counts[key] ?? 0}
          </div>
        </div>
      ))}
    </section>
  );
}
