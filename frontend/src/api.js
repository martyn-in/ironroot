const DIRECT_UPLOAD_LIMIT = 3.5 * 1024 * 1024; // stay safely under Vercel's 4.5 MB body cap
const CHUNK_SIZE = 3 * 1024 * 1024; // 3 MiB raw binary chunks
const UPLOAD_CONCURRENCY = 4;

function createUploadId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function parseErrorMessage(res, fallbackPrefix) {
  let detail = `${fallbackPrefix} (${res.status})`;
  try {
    const text = await res.text();
    if (text) {
      try {
        const data = JSON.parse(text);
        if (data.detail) detail = data.detail;
        else if (data.error?.message) detail = data.error.message;
      } catch {
        if (res.status === 413) {
          detail = "Upload rejected: request exceeded platform size limit (413).";
        } else if (res.status === 504) {
          detail = "Scan timed out on the server (504). Please try again.";
        }
      }
    }
  } catch {
    // ignore read failure
  }
  return detail;
}

export async function uploadFirmware(file, deviceInfo, onProgress, deviceClass = "") {
  const trimmedDevice = deviceInfo && deviceInfo.trim() ? deviceInfo.trim() : null;
  const trimmedClass = deviceClass && deviceClass.trim() ? deviceClass.trim() : null;

  if (file.size <= DIRECT_UPLOAD_LIMIT) {
    onProgress?.("Uploading & scanning firmware...");
    const formData = new FormData();
    formData.append("file", file);
    if (trimmedDevice) {
      formData.append("device_info", trimmedDevice);
    }
    if (trimmedClass) {
      formData.append("device_class", trimmedClass);
    }

    const res = await fetch("/api/scans", {
      method: "POST",
      body: formData,
    });

    if (!res.ok) {
      throw new Error(await parseErrorMessage(res, "Upload failed"));
    }
    return res.json();
  }

  // Large firmware images (> 3.5 MB) upload in 3 MiB chunks to stay under Vercel's 4.5 MB cap.
  const uploadId = createUploadId();
  const totalParts = Math.ceil(file.size / CHUNK_SIZE);
  let completedParts = 0;
  let nextIndex = 0;

  onProgress?.(`Uploading part 0/${totalParts}...`);

  async function worker() {
    while (nextIndex < totalParts) {
      const partIndex = nextIndex;
      nextIndex += 1;
      const start = partIndex * CHUNK_SIZE;
      const end = Math.min(start + CHUNK_SIZE, file.size);
      const chunk = file.slice(start, end);

      const partRes = await fetch(`/api/uploads/${uploadId}/parts/${partIndex}`, {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream" },
        body: chunk,
      });
      if (!partRes.ok) {
        throw new Error(
          await parseErrorMessage(partRes, `Chunk ${partIndex + 1}/${totalParts} upload failed`)
        );
      }
      completedParts += 1;
      onProgress?.(`Uploading part ${completedParts}/${totalParts}...`);
    }
  }

  const workers = Array.from(
    { length: Math.min(UPLOAD_CONCURRENCY, totalParts) },
    () => worker()
  );
  await Promise.all(workers);

  onProgress?.("Extracting & running static security scanners...");
  const completeRes = await fetch(`/api/uploads/${uploadId}/complete`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      filename: file.name,
      total_parts: totalParts,
      device_info: trimmedDevice,
      device_class: trimmedClass,
    }),
  });

  if (!completeRes.ok) {
    throw new Error(await parseErrorMessage(completeRes, "Scan initialization failed"));
  }
  return completeRes.json();
}

export async function fetchScan(scanId) {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch scan status (${res.status})`);
  }
  return res.json();
}

export async function fetchFindings(scanId, filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value) params.set(key, value);
  }
  const qs = params.toString();
  const url = `/api/scans/${encodeURIComponent(scanId)}/findings${qs ? `?${qs}` : ""}`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch findings (${res.status})`);
  }
  return res.json();
}

export async function selectFirmwareCandidate(scanId, candidateId) {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/select-firmware`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ candidate_id: candidateId }),
  });
  if (!res.ok) {
    throw new Error(await parseErrorMessage(res, "Firmware selection failed"));
  }
  return res.json();
}

export async function fetchHealth() {
  const res = await fetch("/api/health");
  if (!res.ok) {
    throw new Error(`Backend health check failed (${res.status})`);
  }
  return res.json();
}

export async function fetchValidationMetrics() {
  const res = await fetch("/api/validation");
  if (!res.ok) {
    throw new Error(`Failed to fetch validation metrics (${res.status})`);
  }
  return res.json();
}
