export async function uploadFirmware(file, deviceInfo) {
  const formData = new FormData();
  formData.append("file", file);
  if (deviceInfo && deviceInfo.trim()) {
    formData.append("device_info", deviceInfo.trim());
  }

  const res = await fetch("/api/scans", {
    method: "POST",
    body: formData,
  });

  if (!res.ok) {
    let detail = `Upload failed (${res.status})`;
    try {
      const data = await res.json();
      if (data.detail) detail = data.detail;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(detail);
  }
  return res.json();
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

export async function fetchValidationMetrics() {
  const res = await fetch("/api/validation");
  if (!res.ok) {
    throw new Error(`Failed to fetch validation metrics (${res.status})`);
  }
  return res.json();
}
