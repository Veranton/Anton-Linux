//! Offline activation command. Trust anchors are selected at application build time.
fn main() -> anyhow::Result<()> {
    use anton::definitions::*;
    use std::{
        fs::{self, File},
        os::unix::fs::MetadataExt,
    };
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "installation requires an administrator"
    );
    let root = PIN.ok_or_else(|| anyhow::anyhow!("build has no pinned release root"))?;
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: anton_defs SIGNED-UPDATE.json"))?;
    let update = serde_json::from_slice(&read_bounded(File::open(path)?)?)?;
    let directory = directory();
    for ancestor in directory.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = match fs::symlink_metadata(ancestor) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o755).create(ancestor)?;
                fs::symlink_metadata(ancestor)?
            }
            Err(e) => return Err(e.into()),
        };
        anyhow::ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "untrusted installation directory"
        );
    }
    install(&directory, root, update, jiff::Timestamp::now().as_second())
}
