//! One worker handles a bounded sequence of files from the same user and pack generation.
use anyhow::{ensure, Result};
use std::{
    fs::File,
    io::{ErrorKind, Read},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub struct Session {
    child: Child,
    channel: UnixStream,
    generation: Option<[u8; 32]>,
    requests: u16,
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Session {
    pub fn generation(definitions: &Option<(File, anton_engine::Pack)>) -> Option<[u8; 32]> {
        definitions.as_ref().map(|(_, pack)| pack.fingerprint())
    }
    pub fn reusable(&mut self, generation: Option<[u8; 32]>) -> Result<bool> {
        Ok(
            self.requests < 256
                && self.generation == generation
                && self.child.try_wait()?.is_none(),
        )
    }
    pub fn spawn(definitions: &Option<(File, anton_engine::Pack)>) -> Result<Self> {
        let (channel, peer) = UnixStream::pair()?;
        channel.set_read_timeout(Some(Duration::from_millis(50)))?;
        channel.set_write_timeout(Some(Duration::from_secs(1)))?;
        let mut command = Command::new(std::env::current_exe()?.with_file_name("anton_worker"));
        if let Some((source, _)) = definitions {
            let fd = source.as_raw_fd();
            command.arg("--definitions-fd");
            // dup2 and fcntl are async-signal-safe between fork and exec.
            unsafe {
                command.pre_exec(move || {
                    if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = command
            .arg("--session")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            child,
            channel,
            generation: Self::generation(definitions),
            requests: 0,
        })
    }
    fn receive(&mut self, mut buf: &mut [u8], deadline: Instant) -> Result<()> {
        while !buf.is_empty() {
            ensure!(Instant::now() < deadline, "worker_timeout");
            match self.channel.read(buf) {
                Ok(0) => anyhow::bail!("worker exited"),
                Ok(n) => buf = &mut buf[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    pub fn scan(
        &mut self,
        file: &File,
        pack: &anton_engine::Pack,
    ) -> Result<anton_engine::Finding> {
        anton::local_service::send_scan_handle(&self.channel, file)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut length = [0u8; 4];
        self.receive(&mut length, deadline)?;
        let length = u32::from_be_bytes(length) as usize;
        ensure!(length <= 32768, "worker response too large");
        let mut bytes = vec![0; length];
        self.receive(&mut bytes, deadline)?;
        self.requests += 1;
        Ok(anton_engine::decode_response(&bytes, pack)?)
    }
}
