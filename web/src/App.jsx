import { useCallback } from "react";
import ScanActivity from "./components/ScanActivity.jsx";
import { usePoll } from "./hooks/usePoll.js";
import { getDashboard, getScans } from "./services/api.js";

const label = (value) => value.replaceAll("_", " ");

function ScanHistory({ history }) {
  return (
    <section className="panel min-w-0 p-5" aria-labelledby="history-title">
      <h2 id="history-title" className="mb-4 text-lg font-semibold">Scan history</h2>
      {history.error && <p className="error-message" role="alert">{history.error}</p>}
      {history.loading && <p className="muted">Loading scan history…</p>}
      {history.data?.scans.length === 0 && <p className="muted">No scans recorded yet.</p>}
      <ul className="divide-y divide-slate-800">
        {history.data?.scans.slice(0, 30).map((scan) => (
          <li key={scan.id} className="py-3 text-sm">
            <p className="font-medium capitalize">
              {label(scan.verdict)} · {scan.complete ? "complete" : "incomplete"}
            </p>
            <p className="muted">
              {new Date(scan.timestamp * 1000).toLocaleString()} · {scan.bytes_inspected} bytes inspected
            </p>
            {scan.reason && <p className="muted">{label(scan.reason)}</p>}
            <p className="break-words text-slate-300">{scan.evidence.join(", ")}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function App() {
  const dashboard = usePoll(getDashboard);
  const history = usePoll(getScans);
  const status = dashboard.data?.status;

  const refreshDashboard = dashboard.refresh;
  const refreshHistory = history.refresh;
  const refreshResults = useCallback(() => {
    refreshDashboard();
    refreshHistory();
  }, [refreshDashboard, refreshHistory]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:bg-blue-600 focus:p-3">
        Skip to content
      </a>
      <header className="border-b border-slate-800">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-5 py-4 sm:px-8">
          <h1 className="text-lg font-bold">Anton Linux</h1>
          <p className="muted capitalize">{status ? label(status.mode) : "Connecting"}</p>
        </div>
      </header>
      <main id="main-content" tabIndex={-1} className="mx-auto grid max-w-6xl gap-5 px-5 py-6 sm:px-8">
        <section className="panel p-5" aria-labelledby="status-title">
          <h2 id="status-title" className="mb-4 text-lg font-semibold">Scanner status</h2>
          {dashboard.error && <p className="error-message" role="alert">{dashboard.error}</p>}
          {dashboard.loading && <p className="muted">Loading scanner status…</p>}
          {status && (
            <dl className="grid gap-4 text-sm sm:grid-cols-3">
              <div><dt className="muted">Scan directory</dt><dd className="capitalize">{status.root_status}</dd></div>
              <div><dt className="muted">Definitions</dt><dd className="capitalize">{label(status.definitions)}</dd></div>
              <div><dt className="muted">Continuous monitoring</dt><dd className="capitalize">{label(status.monitoring_health)}</dd></div>
            </dl>
          )}
        </section>
        <div className="grid items-start gap-5 md:grid-cols-2">
          <div className="grid min-w-0 gap-5">
            <ScanActivity ready={status?.root_status === "ready" && !dashboard.error} refreshResults={refreshResults} />
            <section className="panel p-5" aria-labelledby="findings-title">
              <h2 id="findings-title" className="mb-4 text-lg font-semibold">Recent findings</h2>
              {dashboard.data?.detections.length === 0 && <p className="muted">No findings recorded.</p>}
              <ul className="divide-y divide-slate-800">
                {dashboard.data?.detections.slice(0, 20).map((item) => (
                  <li key={item.scan_id} className="break-words py-3 text-sm">
                    <p className="font-medium">{item.path}</p>
                    <p className="text-amber-300">{item.evidence.join(", ")}</p>
                  </li>
                ))}
              </ul>
            </section>
          </div>
          <ScanHistory history={history} />
        </div>
      </main>
    </div>
  );
}
