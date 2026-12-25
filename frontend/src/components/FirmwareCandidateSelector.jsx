import React, { useState } from "react";

function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function FirmwareCandidateSelector({
  candidates,
  onSelectCandidate,
  isSubmitting,
}) {
  const [chosenId, setChosenId] = useState("");
  const [error, setError] = useState("");

  async function handleConfirm() {
    if (!chosenId) {
      setError("Please select one firmware image to analyze.");
      return;
    }
    setError("");
    try {
      await onSelectCandidate(chosenId);
    } catch (err) {
      setError(err.message || "Failed to start analysis for the selected firmware.");
    }
  }

  return (
    <section className="glass-panel p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-slate-900">
            Select Firmware Candidate
          </h3>
          <p className="mt-1 text-xs text-slate-600">
            Multiple valid router firmware images were discovered inside the uploaded archive.
            Choose one candidate explicitly — IronRoot never merges unrelated images or auto-picks
            the largest file.
          </p>
        </div>
        <span className="rounded-full border border-indigo-200/80 bg-indigo-50/75 px-3 py-1 font-mono text-xs font-semibold text-indigo-700 tabular-nums">
          {candidates.length} candidates
        </span>
      </div>

      <div className="mt-4 space-y-2.5">
        {candidates.map((cand) => {
          const isChosen = chosenId === cand.candidate_id;
          return (
            <label
              key={cand.candidate_id}
              className={`flex cursor-pointer items-start gap-3.5 rounded-2xl border p-4 transition ${
                isChosen
                  ? "border-indigo-400 bg-indigo-50/75 shadow-[0_0_0_3px_rgba(99,102,241,0.12)]"
                  : "border-white/85 bg-white/60 hover:border-indigo-200 hover:bg-white/80"
              }`}
            >
              <input
                type="radio"
                name="firmware-candidate"
                value={cand.candidate_id}
                checked={isChosen}
                onChange={() => setChosenId(cand.candidate_id)}
                className="mt-1 h-4 w-4 accent-indigo-600"
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-bold text-slate-900 break-all">
                    {cand.filename}
                  </span>
                  <span className="rounded-full border border-sky-200/80 bg-sky-50/80 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-700">
                    {cand.detected_format}
                  </span>
                  <span className="rounded-full border border-slate-200/80 bg-white/80 px-2 py-0.5 font-mono text-[10px] font-medium text-slate-600 tabular-nums">
                    {formatBytes(cand.file_size)}
                  </span>
                </div>
                <p className="break-all font-mono text-xs text-slate-600">
                  Path: {cand.relative_path}
                </p>
                <p className="break-all font-mono text-[11px] text-slate-500">
                  SHA-256: {cand.sha256}
                </p>
                {cand.discovery_reason && (
                  <p className="text-[11px] text-slate-500">{cand.discovery_reason}</p>
                )}
              </div>
            </label>
          );
        })}
      </div>

      {error && (
        <div className="mt-4 rounded-xl border border-rose-300/75 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-700">
          {error}
        </div>
      )}

      <div className="mt-5 flex justify-end">
        <button
          type="button"
          onClick={handleConfirm}
          disabled={!chosenId || isSubmitting}
          className="candy-btn px-5 py-2 text-sm disabled:opacity-50"
        >
          {isSubmitting ? "Starting Analysis..." : "Analyze Selected Firmware"}
        </button>
      </div>
    </section>
  );
}
