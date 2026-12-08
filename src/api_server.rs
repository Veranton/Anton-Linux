//! Private per-user service for the on-demand diagnostic preview.
#[path = "api_server/history.rs"]
mod history;
#[path = "api_server/session.rs"]
mod session;
#[path = "api_server/tree.rs"]
mod tree;
mod unix {
    use super::session::Session;
    use super::tree;
    use anton::local_service::{enroll, history_path, open_relative, socket_path};
    use anyhow::{bail, Result};
    use axum::{
        extract::{DefaultBodyLimit, State},
        http::StatusCode,
        routing::{get, post},
        Json, Router,
    };
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::{
        fs::{File, OpenOptions},
        os::unix::{
            fs::{FileTypeExt, OpenOptionsExt},
            io::AsRawFd,
        },
        path::Path,
        sync::Arc,
        time::Duration,
    };
    use tokio::sync::Semaphore;

    #[derive(Clone)]
    pub(crate) struct Service {
        pub(crate) root: Option<Arc<anton::local_service::EnrolledRoot>>,
        pub(crate) recent: Arc<std::sync::Mutex<std::collections::VecDeque<Value>>>,
        pub(crate) enrollment: &'static str,
        pub(crate) quick: Option<std::path::PathBuf>,
        pub(crate) runtime_id: (u64, u64),
        pub(crate) jobs: Arc<std::sync::Mutex<Option<Arc<tree::Job>>>>,
        pub(crate) capacity: Arc<Semaphore>,
        pub(crate) history: Arc<std::sync::Mutex<super::history::History>>,
        pub(crate) worker: Arc<std::sync::Mutex<Option<Session>>>,
    }

    pub(crate) type Reply = (StatusCode, Json<Value>);
    pub(crate) fn error(status: StatusCode, reason: &str) -> Reply {
        (
            status,
            Json(json!({"success":false,"complete":false,"error":reason})),
        )
    }

    #[derive(Deserialize)]
    struct Target {
        path: String,
    }

    pub(crate) fn inspect_file(
        s: &Service,
        file: File,
        definitions: &Option<(File, anton_engine::Pack)>,
        subject: &Path,
    ) -> Result<(u64, anton_engine::Finding), &'static str> {
        let generation = Session::generation(definitions);
        let before = file.metadata().map_err(|_| "file_unavailable")?;
        let mut worker = s.worker.lock().map_err(|_| "worker_failed")?;
        if !worker
            .as_mut()
            .is_some_and(|w| w.reusable(generation).unwrap_or(false))
        {
            *worker = Some(Session::spawn(definitions).map_err(|_| "worker_failed")?);
        }
        let pack = definitions
            .as_ref()
            .map(|(_, p)| p)
            .unwrap_or_else(|| anton_engine::diagnostic_pack());
        let finding = match worker.as_mut().unwrap().scan(&file, pack) {
            Ok(f) => f,
            Err(_) => {
                worker.take();
                return Err("inspection_incomplete");
            }
        };
        drop(worker);
        let after = file.metadata().map_err(|_| "file_unavailable")?;
        if before.len() != after.len()
            || before.modified().map_err(|_| "file_unavailable")?
                != after.modified().map_err(|_| "file_unavailable")?
        {
            return Err("file_changed");
        }
        let id = s
            .history
            .lock()
            .map_err(|_| "history_unavailable")?
            .append(&finding)
            .map_err(|_| "history_unavailable")?;
        if !finding.evidence.is_empty() {
            let mut recent = s.recent.lock().map_err(|_| "history_unavailable")?;
            if recent.len() == 100 {
                recent.pop_front();
            }
            recent.push_back(json!({"scan_id":id,"path":subject.to_string_lossy(),"timestamp_ms":jiff::Timestamp::now().as_millisecond(),"evidence":finding.evidence,"members":finding.members}));
        }
        Ok((id, finding))
    }

    async fn scan(State(s): State<Service>, Json(target): Json<Target>) -> Reply {
        let Some(root) = s.root.clone() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, s.enrollment);
        };
        let Ok(slot) = s.capacity.clone().try_acquire_owned() else {
            return error(StatusCode::TOO_MANY_REQUESTS, "busy");
        };
        let result = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let file =
                open_relative(&root, Path::new(&target.path)).map_err(|_| "file_unavailable")?;
            let definitions =
                anton::definitions::active_snapshot().map_err(|_| "definitions_unavailable")?;
            let (id, finding) = inspect_file(&s, file, &definitions, Path::new(&target.path))?;
            let mut response = json!(finding);
            response["scan_id"] = json!(id);
            Ok(response)
        })
        .await;
        match result {
            Ok(Ok(finding)) => (StatusCode::OK, Json(json!(finding))),
            Ok(Err(reason)) => error(StatusCode::UNPROCESSABLE_ENTITY, reason),
            Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "worker_failed"),
        }
    }

    async fn status(State(s): State<Service>) -> Json<Value> {
        let root_status = if s.root.as_ref().is_some_and(|root| !root.available()) {
            "degraded"
        } else {
            s.enrollment
        };
        Json(
            json!({"mode":"report_only","definitions":if anton::definitions::PIN.is_some() {"signed_pack_required"} else {"diagnostic_only"},"monitoring_enabled":false,"dropped_events":0,
            "monitoring_health":"unavailable","root_status":root_status,"persistent_history":true}),
        )
    }
    async fn history(State(s): State<Service>) -> Reply {
        match tokio::task::spawn_blocking(move || {
            s.history.lock().unwrap_or_else(|p| p.into_inner()).list()
        })
        .await
        {
            Ok(Ok(records)) => (StatusCode::OK, Json(json!({"scans":records}))),
            _ => error(StatusCode::INTERNAL_SERVER_ERROR, "history_unavailable"),
        }
    }
    async fn clear_history(State(s): State<Service>) -> Reply {
        s.recent.lock().unwrap_or_else(|p| p.into_inner()).clear();
        match tokio::task::spawn_blocking(move || {
            s.history.lock().unwrap_or_else(|p| p.into_inner()).clear()
        })
        .await
        {
            Ok(Ok(())) => (StatusCode::OK, Json(json!({"success":true}))),
            _ => error(StatusCode::INTERNAL_SERVER_ERROR, "history_unavailable"),
        }
    }
    fn router(s: Service) -> Router {
        Router::new()
            .route("/api/status", get(status))
            .route(
                "/api/detections",
                get(|State(s): State<Service>| async move {
                    let mut recent = s.recent.lock().unwrap_or_else(|p| p.into_inner());
                    let cutoff = jiff::Timestamp::now().as_millisecond() - 7 * 24 * 3600 * 1000;
                    recent.retain(|r| r["timestamp_ms"].as_i64().is_some_and(|t| t >= cutoff));
                    Json(json!({"detections":recent.iter().rev().collect::<Vec<_>>()}))
                }),
            )
            .route("/api/scan/file", post(scan))
            .route("/api/scan/quick", post(tree::quick))
            .route("/api/scan/full", post(tree::full))
            .route("/api/scan/jobs/:id", get(tree::status).delete(tree::cancel))
            .route("/api/scans", get(history).delete(clear_history))
            .layer(DefaultBodyLimit::max(8192))
            .with_state(s)
    }
    pub async fn serve() -> Result<()> {
        use hyper::server::conn::http1;
        use hyper_util::{rt::TokioIo, service::TowerToHyperService};
        use tokio::signal::unix::{signal, SignalKind};
        if unsafe { libc::geteuid() } == 0 {
            bail!("run the per-user service without elevated privileges");
        }
        let mut terminate = signal(SignalKind::terminate())?;
        let (root, enrollment) = match std::env::var_os("ANTON_SCAN_ROOT") {
            None => (None, "unconfigured"),
            Some(path) => match enroll(Path::new(&path)) {
                Ok(f) => (Some(Arc::new(f)), "ready"),
                Err(_) => (None, "degraded"),
            },
        };
        let path = socket_path()?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.with_extension("lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("service already running or lock unavailable");
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.file_type().is_socket() {
                bail!("unexpected file at socket path");
            }
            std::fs::remove_file(&path)?;
        }
        let history = Arc::new(std::sync::Mutex::new(super::history::History::load(
            &history_path(&path)?,
        )?));
        let listener = tokio::net::UnixListener::bind(&path)?;
        use std::os::unix::fs::MetadataExt;
        let runtime = std::fs::metadata(path.parent().unwrap())?;
        let jobs: Arc<std::sync::Mutex<Option<Arc<tree::Job>>>> = Default::default();
        let service = Service {
            recent: Default::default(),
            runtime_id: (runtime.dev(), runtime.ino()),
            quick: std::env::var_os("ANTON_QUICK_ROOT").map(Into::into),
            jobs: jobs.clone(),
            root,
            worker: Arc::new(std::sync::Mutex::new(None)),
            history: history.clone(),
            enrollment,
            capacity: Arc::new(Semaphore::new(1)),
        };
        let app = router(service);
        let connections = Arc::new(Semaphore::new(16));
        let mut retention = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = terminate.recv() => break,
                _ = retention.tick() => {
                    let history=history.clone();
                    tokio::task::spawn_blocking(move || history.lock().unwrap_or_else(|p|p.into_inner()).expire()).await??;
                }
                next = listener.accept() => {
                    let (stream,_) = next?;
                    if stream.peer_cred().map(|c|c.uid()).ok() != Some(unsafe { libc::geteuid() }) { continue; }
                    let Ok(slot) = connections.clone().try_acquire_owned() else { continue; };
                    let service = TowerToHyperService::new(app.clone());
                    tokio::spawn(async move {
                        let _slot = slot;
                        let _ = tokio::time::timeout(Duration::from_secs(15),http1::Builder::new()
                            .keep_alive(false).serve_connection(TokioIo::new(stream),service)).await;
                    });
                }
            }
        }
        if let Some(job) = jobs.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            job.stop();
        }
        std::fs::remove_file(path)?;
        Ok(())
    }
}

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(unix::serve())
}
