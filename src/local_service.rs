//! Per-user Unix socket and descriptor-relative file access for the report-only preview.
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub fn socket_path() -> Result<PathBuf> {
    let dir = match std::env::var_os("ANTON_RUNTIME_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => dirs::home_dir()
            .context("missing home directory")?
            .join(".anton-runtime"),
    };
    ensure_private_directory(&dir)?;
    Ok(dir.join("anton.sock"))
}

pub fn history_path(socket: &Path) -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("ANTON_HISTORY_DIR") {
        let dir = PathBuf::from(dir);
        ensure_private_directory(&dir)?;
        return Ok(dir.join("anton.history.json"));
    }
    Ok(socket.with_extension("history.json"))
}

fn ensure_private_directory(dir: &Path) -> Result<()> {
    if !dir.is_absolute() {
        bail!("state directory must be absolute");
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        other => other?,
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        bail!("state directory must be private and owned by the service user");
    }
    Ok(())
}

pub struct EnrolledRoot {
    path: PathBuf,
    handle: File,
    device: u64,
    inode: u64,
}

impl EnrolledRoot {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn available(&self) -> bool {
        fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.is_dir() && m.dev() == self.device && m.ino() == self.inode)
    }
}
pub fn enroll(path: &Path) -> Result<EnrolledRoot> {
    let absolute = fs::canonicalize(path)?;
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&absolute)?;
    let metadata = handle.metadata()?;
    Ok(EnrolledRoot {
        path: absolute,
        device: metadata.dev(),
        inode: metadata.ino(),
        handle,
    })
}

pub fn open_relative(root: &EnrolledRoot, relative: &Path) -> Result<File> {
    anyhow::ensure!(root.available(), "enrolled root unavailable");
    let mut handle = root.handle.try_clone()?;
    let mut parts = relative.components().peekable();
    if parts.peek().is_none() {
        bail!("missing file");
    }
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            bail!("expected root-relative file");
        };
        let name = CString::new(name.as_bytes())?;
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        if parts.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // The parent descriptor stays open throughout lookup. Never reopen a checked path.
        let fd = unsafe { libc::openat(handle.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        handle = unsafe { File::from_raw_fd(fd) };
    }
    if !handle.metadata()?.is_file() {
        bail!("expected a regular file");
    }
    anyhow::ensure!(root.available(), "enrolled root changed");
    Ok(handle)
}

async fn service_request(
    method: hyper::Method,
    uri: &str,
    body: Vec<u8>,
) -> Result<serde_json::Value> {
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Bytes, client::conn::http1, Request};
    let stream = tokio::net::UnixStream::connect(socket_path()?).await?;
    let (mut sender, connection) = http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), 65536)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid service response"))?
        .to_bytes();
    let result: serde_json::Value = serde_json::from_slice(&bytes)?;
    if !status.is_success() {
        bail!("scan request failed ({status}): {result}");
    }
    Ok(result)
}
pub async fn scan_client(path: &str) -> Result<()> {
    use hyper::Method;
    let route = match path {
        "--full" => "/api/scan/full",
        "--quick" => "/api/scan/quick",
        _ => {
            let result = service_request(
                Method::POST,
                "/api/scan/file",
                serde_json::to_vec(&serde_json::json!({"path":path}))?,
            )
            .await?;
            println!("{result}");
            return Ok(());
        }
    };
    let job = service_request(Method::POST, route, Vec::new()).await?;
    let id = job["job_id"].as_str().context("missing job ID")?;
    anyhow::ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid job ID"
    );
    let uri = format!("/api/scan/jobs/{id}");
    loop {
        let status = service_request(Method::GET, &uri, Vec::new()).await?;
        let state = status["progress"]["state"]
            .as_str()
            .context("missing job state")?;
        if state != "running" {
            println!("{status}");
            anyhow::ensure!(state == "complete", "scan ended with {state} coverage");
            return Ok(());
        }
        tokio::select! {
            result=tokio::signal::ctrl_c()=>{result?;service_request(Method::DELETE,&uri,Vec::new()).await?;bail!("scan cancellation requested");}
            _=tokio::time::sleep(std::time::Duration::from_millis(150))=>{}
        }
    }
}

/// Transfer a read-only open file to the persistent worker without granting path access.
pub fn send_scan_handle(socket: &std::os::unix::net::UnixStream, file: &File) -> Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    let fds = [file.as_raw_fd()];
    let written = sendmsg::<()>(
        socket.as_raw_fd(),
        &[std::io::IoSlice::new(b"F")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )?;
    anyhow::ensure!(written == 1, "worker request truncated");
    Ok(())
}

pub fn receive_scan_handle(socket: &std::os::unix::net::UnixStream) -> Result<Option<File>> {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    let mut byte = [0u8];
    let mut data = [std::io::IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!([std::os::fd::RawFd; 1]);
    let msg = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut data,
        Some(&mut space),
        MsgFlags::empty(),
    )?;
    if msg.bytes == 0 {
        return Ok(None);
    }
    let mut files = Vec::new();
    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg {
            // recvmsg installs new descriptors owned by this worker.
            files.extend(fds.into_iter().map(|fd| unsafe { File::from_raw_fd(fd) }));
        }
    }
    anyhow::ensure!(byte == *b"F" && files.len() == 1, "invalid worker request");
    Ok(files.pop())
}

impl EnrolledRoot {
    pub fn directory(&self, relative: &Path) -> Result<File> {
        use nix::{
            fcntl::{openat, OFlag},
            sys::stat::Mode,
        };
        anyhow::ensure!(self.available(), "enrolled root changed");
        let flags = OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
        let mut dir = File::from(openat(&self.handle, ".", flags, Mode::empty())?);
        for part in relative.components() {
            let Component::Normal(name) = part else {
                bail!("expected relative subdirectory");
            };
            dir = File::from(openat(&dir, name, flags, Mode::empty())?);
        }
        Ok(dir)
    }
}
