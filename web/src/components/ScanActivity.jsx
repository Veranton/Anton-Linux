import { useEffect, useState } from "react";
import { cancelJob, fullScan, getJob, scanFile } from "../services/api.js";
import { createPoller } from "../services/polling.js";

const label = (value) => value.replaceAll("_", " ");

export default function ScanActivity({ ready, refreshResults }) {
  const [path, setPath] = useState("");
  const [finding, setFinding] = useState(null);
  const [jobId, setJobId] = useState(null);
  const [progress, setProgress] = useState(null);
  const [pending, setPending] = useState(false);
  const [cancelled, setCancelled] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [pollError, setPollError] = useState(null);
  const running = jobId && (!progress || progress.state === "running");

  useEffect(() => {
    if (!jobId) return;
    const poller = createPoller({
      load: (options) => getJob(jobId, options),
      interval: 500,
      onData({ progress }) {
        setProgress(progress);
        setPollError(null);
        if (progress.state !== "running") {
          poller.dispose();
          refreshResults();
        }
      },
      onError(error) {
        setPollError(error.message);
        if (error.status === 404) {
          poller.dispose();
          setJobId(null);
        }
      },
    });
    return () => poller.dispose();
  }, [jobId, refreshResults]);

  async function start(action) {
    setPending(true);
    setActionError(null);
    setPollError(null);
    setFinding(null);
    setProgress(null);
    setJobId(null);
    setCancelled(false);
    try {
      const result = await action();
      if (result.job_id) {
        setJobId(result.job_id);
      } else {
        setFinding(result);
        refreshResults();
      }
    } catch (error) {
      setActionError(error.message);
    } finally {
      setPending(false);
    }
  }

  async function cancel() {
    setPending(true);
    setActionError(null);
    try {
      await cancelJob(jobId);
      setCancelled(true);
    } catch (error) {
      setActionError(error.message);
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="panel p-5" aria-labelledby="scan-title">
      <h2 id="scan-title" className="mb-4 text-lg font-semibold">Run a scan</h2>
      {actionError && <p className="error-message" role="alert">{actionError}</p>}
      {pollError && <p className="error-message" role="alert">{pollError}</p>}
      <form onSubmit={(event) => { event.preventDefault(); start(() => scanFile(path)); }}>
        <label htmlFor="scan-path" className="muted mb-2 block">File path relative to the scan directory</label>
        <div className="flex flex-wrap gap-2">
          <input
            id="scan-path"
            className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            placeholder="diagnostic.txt"
            value={path}
            onChange={(event) => setPath(event.target.value)}
            required
          />
          <button type="submit" className="primary-button" disabled={!ready || pending || running}>Scan file</button>
        </div>
      </form>
      <div className="mt-4 flex flex-wrap gap-2">
        <button type="button" className="secondary-button" onClick={() => start(fullScan)} disabled={!ready || pending || running}>
          Scan directory
        </button>
        {running && (
          <button type="button" className="secondary-button" disabled={pending || cancelled} onClick={cancel}>
            {cancelled ? "Cancellation requested" : "Cancel scan"}
          </button>
        )}
      </div>
      <div aria-live="polite">
        {pending && !finding && !jobId && <p className="muted mt-4">Request in progress…</p>}
        {jobId && (
          <div className="mt-4 text-sm">
            <p className="font-medium capitalize">Directory scan · {progress?.state ?? "running"}</p>
            {progress && <p className="muted">{progress.files} files · {progress.matches} matches · {progress.incomplete} incomplete · {progress.excluded} excluded</p>}
            {progress?.first_error && <p className="muted">{label(progress.first_error)}</p>}
          </div>
        )}
        {finding && (
          <div className="mt-4 text-sm">
            <p className="font-medium capitalize">File scan · {label(finding.verdict)} · {finding.complete ? "complete" : "incomplete"}</p>
            <p className="muted">{finding.bytes_inspected} bytes inspected</p>
            {finding.reason && <p className="muted">{label(finding.reason)}</p>}
            <p className="break-words text-slate-300">{finding.evidence.join(", ")}</p>
          </div>
        )}
      </div>
    </section>
  );
}
