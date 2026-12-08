//! A single bounded background job walks open directories and scans their regular files.
use super::unix::{error, inspect_file, Reply, Service};
use axum::{
    extract::{Path as JobPath, State},
    http::StatusCode,
    Json,
};
use nix::{
    dir::Dir,
    fcntl::{openat, AtFlags, OFlag},
    sys::stat::{fstatat, Mode, SFlag},
};
use serde::Serialize;
use serde_json::json;
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

#[derive(Default, Serialize)]
struct Progress {
    files: u64,
    matches: u64,
    incomplete: u64,
    excluded: u64,
    state: &'static str,
    first_error: Option<&'static str>,
}
pub(crate) struct Job {
    id: String,
    stop: AtomicBool,
    progress: Mutex<Progress>,
}
impl Job {
    pub(crate) fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
    fn update(&self, f: impl FnOnce(&mut Progress)) {
        f(&mut self.progress.lock().unwrap_or_else(|e| e.into_inner()));
    }
    fn partial(&self, reason: &'static str) {
        self.update(|p| {
            p.incomplete += 1;
            p.first_error.get_or_insert(reason);
        });
    }
}
pub(crate) async fn full(State(s): State<Service>) -> Reply {
    start(s, PathBuf::new()).await
}
pub(crate) async fn quick(State(s): State<Service>) -> Reply {
    let Some(dir) = s.quick.clone() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "scan_unavailable");
    };
    start(s, dir).await
}
async fn start(s: Service, relative: PathBuf) -> Reply {
    let Some(root) = s.root.clone() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, s.enrollment);
    };
    let Ok(slot) = s.capacity.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "busy");
    };
    let Ok(dir) = root.directory(&relative) else {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "root_unavailable");
    };
    let Ok(definitions) = anton::definitions::active_snapshot() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "definitions_unavailable");
    };
    let job = Arc::new(Job {
        id: format!("{:032x}", rand::random::<u128>()),
        stop: AtomicBool::new(false),
        progress: Mutex::new(Progress {
            state: "running",
            ..Default::default()
        }),
    });
    let id = job.id.clone();
    *s.jobs.lock().unwrap_or_else(|p| p.into_inner()) = Some(job.clone());
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut walk = Walk {
            service: &s,
            job: &job,
            definitions: &definitions,
            seen: 0,
            started: Instant::now(),
        };
        if let Err(reason) = walk.directory(dir, 0, &relative) {
            job.partial(reason);
        }
        job.update(|p| {
            p.state = if job.stop.load(Ordering::Acquire) {
                "cancelled"
            } else if p.incomplete > 0 {
                "partial"
            } else {
                "complete"
            }
        });
    });
    (
        StatusCode::ACCEPTED,
        Json(json!({"job_id":id,"state":"running"})),
    )
}
struct Walk<'a> {
    service: &'a Service,
    job: &'a Job,
    definitions: &'a Option<(File, anton_engine::Pack)>,
    seen: u64,
    started: Instant,
}
impl Walk<'_> {
    fn directory(
        &mut self,
        dir: File,
        depth: usize,
        relative: &std::path::Path,
    ) -> Result<(), &'static str> {
        if depth >= 64 {
            self.job.partial("directory_depth_budget");
            return Ok(());
        }
        let dir_meta = dir.metadata().map_err(|_| "directory_unavailable")?;
        if (dir_meta.dev(), dir_meta.ino()) == self.service.runtime_id {
            self.job.update(|p| p.excluded += 1);
            return Ok(());
        }
        let mut stream = Dir::from_fd(dir.try_clone().map_err(|_| "directory_unavailable")?.into())
            .map_err(|_| "directory_unavailable")?;
        for entry in stream.iter() {
            if self.job.stop.load(Ordering::Acquire) {
                return Err("cancelled");
            }
            if self.seen >= 500_000 || self.started.elapsed().as_secs() >= 1800 {
                return Err("scan_budget");
            }
            if !self.service.root.as_ref().is_some_and(|r| r.available()) {
                return Err("root_changed");
            }
            let Ok(entry) = entry else {
                self.job.partial("directory_unavailable");
                break;
            };
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.seen += 1;
            let Ok(stat) = fstatat(&dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) else {
                self.job.partial("file_unavailable");
                continue;
            };
            let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
            let directory = kind == SFlag::S_IFDIR;
            if !directory && kind != SFlag::S_IFREG {
                self.job.update(|p| p.excluded += 1);
                continue;
            }
            let mut flags =
                OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
            if directory {
                flags |= OFlag::O_DIRECTORY;
            }
            let Ok(fd) = openat(&dir, name, flags, Mode::empty()) else {
                self.job.partial("file_unavailable");
                continue;
            };
            let file = File::from(fd);
            let Ok(m) = file.metadata() else {
                self.job.partial("file_unavailable");
                continue;
            };
            if m.ino() != stat.st_ino || m.dev() != stat.st_dev as u64 {
                self.job.partial("entry_changed");
                continue;
            }
            use std::os::unix::ffi::OsStrExt;
            let child_path = relative.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            if directory {
                if let Err(e) = self.directory(file, depth + 1, &child_path) {
                    if matches!(e, "root_changed" | "scan_budget" | "cancelled") {
                        return Err(e);
                    }
                    self.job.partial(e);
                }
            } else if m.is_file() {
                match inspect_file(self.service, file, self.definitions, &child_path) {
                    Ok((_, finding)) => self.job.update(|p| {
                        p.files += 1;
                        p.matches += u64::from(!finding.evidence.is_empty());
                        if !finding.complete {
                            p.incomplete += 1;
                            p.first_error.get_or_insert("incomplete_inspection");
                        }
                    }),
                    Err(reason) => self.job.partial(reason),
                }
            } else {
                self.job.partial("entry_changed");
            }
        }
        Ok(())
    }
}
pub(crate) async fn status(State(s): State<Service>, JobPath(id): JobPath<String>) -> Reply {
    let jobs = s.jobs.lock().unwrap_or_else(|e| e.into_inner());
    let Some(job) = jobs.as_ref().filter(|j| j.id == id) else {
        return error(StatusCode::NOT_FOUND, "job_unavailable");
    };
    (
        StatusCode::OK,
        Json(
            json!({"job_id":id,"progress":*job.progress.lock().unwrap_or_else(|e|e.into_inner())}),
        ),
    )
}
pub(crate) async fn cancel(State(s): State<Service>, JobPath(id): JobPath<String>) -> Reply {
    let jobs = s.jobs.lock().unwrap_or_else(|e| e.into_inner());
    let Some(job) = jobs.as_ref().filter(|j| j.id == id) else {
        return error(StatusCode::NOT_FOUND, "job_unavailable");
    };
    job.stop();
    (StatusCode::OK, Json(json!({"job_id":id})))
}
