import React, { useCallback, useEffect, useState } from "react";
import { fetchFindings, fetchScan, fetchValidationMetrics, uploadFirmware } from "./api.js";
import FindingDetail from "./components/FindingDetail.jsx";
import FindingsList from "./components/FindingsList.jsx";
import ScanProgress from "./components/ScanProgress.jsx";
import SeveritySummary from "./components/SeveritySummary.jsx";
import UploadForm from "./components/UploadForm.jsx";
import ValidationMetrics from "./components/ValidationMetrics.jsx";

const TERMINAL_STATUSES = new Set(["completed", "partial", "failed", "unsupported"]);
const RESULTS_STATUSES = new Set(["completed", "partial"]);

export default function App() {
  const [scan, setScan] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [findings, setFindings] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [filters, setFilters] = useState({ severity: "", category: "", status: "" });
  const [pollError, setPollError] = useState("");
  const [validation, setValidation] = useState(null);
  const [valLoading, setValLoading] = useState(false);
  const [valError, setValError] = useState("");

  const loadValidation = useCallback(async () => {
    setValLoading(true);
    setValError("");
    try {
      const data = await fetchValidationMetrics();
      setValidation(data);
    } catch (err) {
      setValError(err.message || "Error loading validation metrics.");
    } finally {
      setValLoading(false);
    }
  }, []);

  useEffect(() => {
    loadValidation();
  }, [loadValidation]);

  useEffect(() => {
    if (scan && TERMINAL_STATUSES.has(scan.status)) {
      loadValidation();
    }
  }, [scan?.scan_id, scan?.status, loadValidation]);

  async function handleUpload(file, deviceInfo) {
    setIsUploading(true);
    setPollError("");
    setFindings([]);
    setSelectedFinding(null);
    setFilters({ severity: "", category: "", status: "" });
    try {
      const created = await uploadFirmware(file, deviceInfo);
      setScan(created);
    } finally {
      setIsUploading(false);
    }
  }

  function handleReset() {
    setScan(null);
    setFindings([]);
    setSelectedFinding(null);
    setFilters({ severity: "", category: "", status: "" });
    setPollError("");
  }

  useEffect(() => {
    if (!scan || TERMINAL_STATUSES.has(scan.status)) return undefined;

    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const updated = await fetchScan(scan.scan_id);
        if (!cancelled) {
          setScan(updated);
          setPollError("");
        }
      } catch (err) {
        if (!cancelled) {
          setPollError(err.message || "Error polling scan status.");
        }
      }
    }, 1000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [scan?.scan_id, scan?.status]);

  useEffect(() => {
    if (!scan || !RESULTS_STATUSES.has(scan.status)) return undefined;

    let cancelled = false;
    fetchFindings(scan.scan_id, filters)
      .then((data) => {
        if (!cancelled) {
          setFindings(data.findings || []);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setPollError(err.message || "Error loading findings.");
        }
      });

    return () => {
      cancelled = true;
    };
  }, [scan?.scan_id, scan?.status, filters]);

  return (
    <div className="relative min-h-screen overflow-x-clip text-slate-800">
      {/* Ambient pastel glass orbs */}
      <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden" aria-hidden="true">
        <div className="absolute -left-24 -top-20 h-96 w-96 rounded-full bg-sky-300/40 blur-3xl" />
        <div className="absolute -right-20 top-10 h-[26rem] w-[26rem] rounded-full bg-violet-300/40 blur-3xl" />
        <div className="absolute bottom-8 left-1/4 h-80 w-80 rounded-full bg-emerald-200/40 blur-3xl" />
        <div className="absolute -bottom-16 right-1/5 h-96 w-96 rounded-full bg-rose-200/45 blur-3xl" />
      </div>

      <header className="sticky top-0 z-20 border-b border-white/80 bg-white/65 backdrop-blur-xl shadow-[0_4px_24px_rgba(15,23,42,0.04)]">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3.5">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 via-sky-500 to-violet-500 text-white shadow-[0_6px_16px_-4px_rgba(99,102,241,0.5),inset_0_1px_0_rgba(255,255,255,0.5)]">
              <svg
                className="h-5 w-5"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M12 2.5l7.5 3.2v5.8c0 4.6-3.2 8.7-7.5 10-4.3-1.3-7.5-5.4-7.5-10V5.7L12 2.5z" />
                <rect x="9" y="9" width="6" height="6" rx="1" />
                <path d="M12 7v2M12 15v2M7 12h2M15 12h2" />
              </svg>
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-900">IronRoot</h1>
              <p className="text-xs font-medium text-slate-500">
                Static Firmware Security Analysis
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 rounded-full border border-emerald-200/80 bg-emerald-50/75 px-3 py-1 text-xs font-medium text-emerald-700 backdrop-blur-md sm:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Static only
            </span>
            {scan && (
              <button
                type="button"
                onClick={handleReset}
                className="glass-card px-4 py-1.5 text-xs font-semibold text-slate-700 hover:bg-white/85 hover:text-indigo-700"
              >
                New Scan
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-10">
        {!scan ? (
          <div className="mx-auto max-w-2xl pt-2">
            <UploadForm onUpload={handleUpload} isSubmitting={isUploading} />
          </div>
        ) : (
          <>
            <ScanProgress scan={scan} />

            {pollError && (
              <div className="rounded-xl border border-rose-300/75 bg-rose-500/10 px-4 py-2.5 text-sm font-medium text-rose-700 backdrop-blur-md">
                {pollError}
              </div>
            )}

            {scan.status === "unsupported" ? (
              <div className="glass-panel border-violet-300/75 bg-violet-50/75 p-6 text-center">
                <h3 className="text-base font-bold text-violet-900">Unsupported Firmware Format</h3>
                <p className="mt-1.5 text-sm text-violet-800">
                  Vulnerability counts are unavailable because this image could not be unpacked into
                  a supported filesystem (SquashFS, JFFS2, or CPIO). An unsupported scan never
                  indicates zero vulnerabilities.
                </p>
              </div>
            ) : scan.status === "failed" ? (
              <div className="glass-panel border-rose-300/75 bg-rose-50/75 p-6 text-center">
                <h3 className="text-base font-bold text-rose-900">Assessment Failed</h3>
                <p className="mt-1.5 text-sm text-rose-800">
                  Vulnerability counts are unavailable. A failed scan does not indicate zero
                  vulnerabilities.
                </p>
              </div>
            ) : (
              <>
                {scan.status === "partial" && scan.failed_stages?.length > 0 && (
                  <div className="rounded-xl border border-amber-300/80 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 backdrop-blur-md">
                    <div className="font-semibold">
                      Partial Results — some scanner stage(s) failed:
                    </div>
                    <ul className="mt-1 list-disc pl-5 font-mono text-xs text-amber-800">
                      {scan.failed_stages.map((entry) => (
                        <li key={entry}>{entry}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <SeveritySummary summary={scan.severity_summary} />

                <div className="grid gap-6 lg:grid-cols-3">
                  <div className="lg:col-span-2">
                    <FindingsList
                      findings={findings}
                      filters={filters}
                      onFilterChange={setFilters}
                      selectedId={selectedFinding?.finding_id}
                      onSelect={setSelectedFinding}
                      scanStatus={scan.status}
                    />
                  </div>
                  <div>
                    <FindingDetail finding={selectedFinding} />
                  </div>
                </div>
              </>
            )}
          </>
        )}

        <ValidationMetrics
          metrics={validation}
          loading={valLoading}
          error={valError}
          onRefresh={loadValidation}
        />
      </main>
    </div>
  );
}
