fn main() -> anyhow::Result<()> {
    use std::io::Write;
    let limit = libc::rlimit {
        rlim_cur: 5,
        rlim_max: 5,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CPU, &limit) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    use std::os::fd::FromRawFd;
    let pin = anton::definitions::PIN;
    let owned = if let Some(root) = pin {
        anyhow::ensure!(
            std::env::args().nth(1).as_deref() == Some("--definitions-fd")
                && unsafe { libc::fcntl(3, libc::F_GETFD) } >= 0,
            "no signed definitions descriptor"
        );
        Some(anton::definitions::read_pack(
            unsafe { std::fs::File::from_raw_fd(3) },
            root,
        )?)
    } else {
        None
    };
    let pack = owned
        .as_ref()
        .unwrap_or_else(|| anton_engine::diagnostic_pack());
    if std::env::args().any(|a| a == "--session") {
        // The broker installs its private control socket as standard input.
        let mut socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(0) };
        while let Some(file) = anton::local_service::receive_scan_handle(&socket)? {
            let finding = anton_engine::inspect_report_only(file, pack)?;
            let bytes = serde_json::to_vec(&finding)?;
            socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
            socket.write_all(&bytes)?;
        }
    } else {
        let finding = anton_engine::inspect_report_only(std::io::stdin().lock(), pack)?;
        std::io::stdout().write_all(&serde_json::to_vec(&finding)?)?;
    }
    Ok(())
}
