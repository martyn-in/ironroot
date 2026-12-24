import React, { useRef, useState } from "react";

const ALLOWED_EXT = [".bin", ".img", ".gz"];

function isAllowedFile(file) {
  if (!file || !file.name) return false;
  const lower = file.name.toLowerCase();
  return ALLOWED_EXT.some((ext) => lower.endsWith(ext));
}

export default function UploadForm({ onUpload, isSubmitting }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [deviceInfo, setDeviceInfo] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState("");

  function pickFile(file) {
    if (!file) return;
    if (!isAllowedFile(file)) {
      setError("Only .bin, .img, and .gz (.img.gz/.bin.gz) firmware files are supported.");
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

  function handleDrop(e) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    pickFile(file);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!selectedFile) {
      setError("Please select a .bin, .img, or .gz firmware file.");
      return;
    }
    setError("");
    try {
      await onUpload(selectedFile, deviceInfo);
    } catch (err) {
      setError(err.message || "Failed to upload firmware.");
    }
  }

  return (
    <form onSubmit={handleSubmit} className="glass-panel p-7 sm:p-8">
      <div className="mb-6 flex items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-slate-900">
            Upload Firmware Image
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Static analysis only — IronRoot extracts and inspects router firmware without executing
            or booting anything.
          </p>
        </div>
        <span className="hidden shrink-0 rounded-full border border-indigo-200/80 bg-indigo-50/75 px-3 py-1 text-xs font-medium text-indigo-700 sm:inline-flex">
          .bin / .img / .gz
        </span>
      </div>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={handleDrop}
        onClick={() => inputRef.current?.click()}
        className={`group cursor-pointer rounded-2xl border-2 border-dashed p-9 text-center transition duration-200 ${
          dragActive
            ? "border-indigo-400 bg-indigo-50/70 shadow-[0_0_0_6px_rgba(99,102,241,0.12)]"
            : "border-slate-300/80 bg-white/50 hover:border-indigo-300 hover:bg-white/75"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".bin,.img,.gz"
          className="hidden"
          onChange={(e) => pickFile(e.target.files?.[0])}
        />

        <div
          className={`mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border transition ${
            dragActive || selectedFile
              ? "border-indigo-200/90 bg-gradient-to-br from-sky-100 to-indigo-100 text-indigo-600 shadow-sm"
              : "border-white/90 bg-white/80 text-slate-500 shadow-[0_4px_14px_rgba(15,23,42,0.06)] group-hover:text-indigo-600"
          }`}
        >
          <svg
            className="h-7 w-7"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M12 16V4m0 0l-4 4m4-4l4 4" />
            <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
          </svg>
        </div>

        {selectedFile ? (
          <div className="space-y-1.5">
            <div className="inline-flex max-w-full items-center gap-2 rounded-full border border-indigo-200/80 bg-indigo-50/85 px-3.5 py-1">
              <span className="h-2 w-2 shrink-0 rounded-full bg-indigo-500" />
              <span className="truncate font-mono text-xs font-medium text-indigo-800">
                {selectedFile.name}
              </span>
            </div>
            <p className="text-xs text-slate-500 tabular-nums">
              {(selectedFile.size / 1024).toFixed(1)} KB — click to choose a different file
            </p>
          </div>
        ) : (
          <div>
            <p className="text-sm font-semibold text-slate-800">
              Drop a router firmware file here, or click to browse
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Supports SquashFS, JFFS2, and CPIO firmware images (.bin, .img, .img.gz, .gz)
            </p>
          </div>
        )}
      </div>

      <div className="mt-6">
        <label htmlFor="device-info" className="block text-sm font-medium text-slate-700">
          Device info <span className="font-normal text-slate-400">(optional)</span>
        </label>
        <input
          id="device-info"
          type="text"
          value={deviceInfo}
          onChange={(e) => setDeviceInfo(e.target.value)}
          placeholder="e.g., OpenWrt x86 squashfs-combined"
          className="glass-input mt-2 w-full px-3.5 py-2.5 text-sm"
        />
      </div>

      {error && (
        <div className="mt-4 rounded-xl border border-rose-300/75 bg-rose-500/10 px-3.5 py-2.5 text-sm font-medium text-rose-700">
          {error}
        </div>
      )}

      <div className="mt-6 flex items-center justify-between gap-4">
        <p className="text-xs text-slate-500">
          Isolated static extraction · zero code execution
        </p>
        <button
          type="submit"
          disabled={isSubmitting || !selectedFile}
          className="candy-btn px-6 py-2.5 text-sm"
        >
          {isSubmitting ? "Uploading..." : "Start Static Scan"}
        </button>
      </div>
    </form>
  );
}
