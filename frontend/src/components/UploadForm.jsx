import React, { useRef, useState } from "react";

const ALLOWED_EXT = [
  ".img.gz", ".bin.gz", ".img.xz", ".bin.xz", ".img.bz2", ".bin.bz2", ".tar.gz", ".tgz",
  ".squashfs", ".jffs2", ".sqsh", ".cpio", ".lzma",
  ".bin", ".img", ".dav", ".trx", ".chk", ".rom", ".fw", ".fwp", ".rfw", ".upg",
  ".stk", ".dlf", ".bix", ".rmt", ".enc", ".gz", ".xz", ".bz2", ".zst",
  ".rar", ".zip", ".7z",
];
const ARCHIVE_EXT = [".tar.gz", ".tgz", ".rar", ".zip", ".7z"];

function isAllowedFile(file) {
  if (!file || !file.name) return false;
  const lower = file.name.toLowerCase();
  return ALLOWED_EXT.some((ext) => lower.endsWith(ext));
}

function isArchiveFile(file) {
  if (!file || !file.name) return false;
  const lower = file.name.toLowerCase();
  return ARCHIVE_EXT.some((ext) => lower.endsWith(ext));
}

export default function UploadForm({ onUpload, isSubmitting, uploadStage }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [deviceInfo, setDeviceInfo] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [error, setError] = useState("");

  function pickFile(file) {
    if (!file) return;
    if (!isAllowedFile(file)) {
      setError(
        "Supported formats: .bin, .img, .dav, .trx, .chk, .rom, .fw, .upg, .sqsh/.squashfs, .jffs2, .cpio, .gz/.xz/.bz2/.lzma/.zst, and isolated archives (.rar, .zip, .7z, .tar.gz, .tgz)."
      );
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
      setError("Please select a firmware image or supported archive file.");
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
            Upload Firmware or Archive
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Static analysis only — upload raw firmware or vendor archives. Archives are preprocessed
            inside the hardened Docker isolation boundary without executing any contents.
          </p>
        </div>
        <span className="hidden shrink-0 rounded-full border border-indigo-200/80 bg-indigo-50/75 px-3 py-1 text-xs font-medium text-indigo-700 sm:inline-flex">
          Firmware + Archives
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
          accept=".bin,.img,.dav,.trx,.chk,.rom,.fw,.fwp,.rfw,.upg,.stk,.dlf,.bix,.rmt,.enc,.sqsh,.squashfs,.jffs2,.cpio,.gz,.xz,.bz2,.lzma,.zst,.rar,.zip,.7z,.tgz,.tar.gz"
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
              {(selectedFile.size / 1024).toFixed(1)} KB
              {isArchiveFile(selectedFile)
                ? " · Archive (Docker-isolated preprocessing required)"
                : " · Firmware image"}{" "}
              — click to choose a different file
            </p>
          </div>
        ) : (
          <div>
            <p className="text-sm font-semibold text-slate-800">
              Drop a firmware image or compressed archive here, or click to browse
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Firmware: .bin, .img, .dav, .trx, .chk, .rom, .fw, .gz, .xz, .bz2 · Archives (Docker-isolated): .rar (RAR4/5), .zip, .7z, .tar.gz, .tgz
            </p>
            <div className="mt-3 flex flex-wrap justify-center gap-1.5">
              {[".bin", ".img", ".dav", ".trx", ".chk", ".rom", ".fw", ".gz", ".rar", ".zip", ".7z", ".tar.gz", ".tgz"].map(
                (ext) => (
                  <span
                    key={ext}
                    className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${
                      ARCHIVE_EXT.includes(ext)
                        ? "border-violet-200/80 bg-violet-50/75 text-violet-700"
                        : "border-sky-200/80 bg-sky-50/75 text-sky-700"
                    }`}
                  >
                    {ext}
                  </span>
                )
              )}
            </div>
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
          maxLength={200}
          value={deviceInfo}
          onChange={(e) => setDeviceInfo(e.target.value)}
          placeholder="e.g., OpenWrt x86 squashfs-combined"
          className="glass-input mt-2 w-full px-3.5 py-2.5 text-sm"
        />
      </div>

      {isSubmitting && uploadStage && (
        <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-indigo-200/80 bg-indigo-50/75 px-3.5 py-2.5 text-sm font-medium text-indigo-800">
          <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-indigo-500" />
          <span>{uploadStage}</span>
        </div>
      )}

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
          {isSubmitting ? uploadStage || "Uploading..." : "Start Static Scan"}
        </button>
      </div>
    </form>
  );
}
