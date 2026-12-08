export async function request(
  path,
  { method = "GET", body, signal, timeout = 12000 } = {},
) {
  const controller = new AbortController();
  const abort = () => controller.abort(signal.reason);
  if (signal?.aborted) abort();
  else signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(
    () =>
      controller.abort(new DOMException("Request timed out", "TimeoutError")),
    timeout,
  );
  try {
    const response = await fetch(path, {
      method,
      signal: controller.signal,
      headers:
        body === undefined ? undefined : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      const reason = typeof detail?.error === "string" ? detail.error.replaceAll("_", " ") : null;
      const message = `Request failed (${response.status})`;
      const error = new Error(reason ? `${message}: ${reason}` : message);
      error.status = response.status;
      throw error;
    }
    return await response.json();
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  }
}

export const getScans = (options) => request("/api/scans", options);
export const scanFile = (path) =>
  request("/api/scan/file", { method: "POST", body: { path } });
export const fullScan = () => request("/api/scan/full", { method: "POST" });
export const getJob = (id, options) => request(`/api/scan/jobs/${id}`, options);
export const cancelJob = (id) => request(`/api/scan/jobs/${id}`, { method: "DELETE" });

export async function getDashboard(options) {
  const [status, detections] = await Promise.all([
    request("/api/status", options),
    request("/api/detections", options),
  ]);
  return { status, detections: detections.detections };
}
