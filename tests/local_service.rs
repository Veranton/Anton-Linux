#![cfg(unix)]
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::symlink, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Fixture {
    dir: PathBuf,
    child: Child,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn call(socket: &Path, route: &str, body: &str) -> (u16, Value) {
    request(socket, "POST", route, body)
}
fn request(socket: &Path, method: &str, route: &str, body: &str) -> (u16, Value) {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    write!(s,"{method} {route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (headers, json) = raw.split_once("\r\n\r\n").unwrap();
    (
        headers.split_whitespace().nth(1).unwrap().parse().unwrap(),
        serde_json::from_str(json).unwrap(),
    )
}
#[test]
fn real_cli_broker_worker_and_path_confinement() {
    let dir = PathBuf::from("/tmp").join(format!("an-{:016x}", rand::random::<u64>()));
    let root = dir.join("root");
    fs::create_dir_all(&root).unwrap();
    let runtime = dir.join("run");
    fs::write(root.join("sample"), anton_engine::DIAGNOSTIC).unwrap();
    fs::write(root.join("ordinary"), b"plain text").unwrap();
    fs::write(dir.join("outside"), anton_engine::DIAGNOSTIC).unwrap();
    symlink(&dir, root.join("link")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_anton_api"))
        .env("ANTON_RUNTIME_DIR", &runtime)
        .env("ANTON_SCAN_ROOT", &root)
        .env_remove("ANTON_QUICK_ROOT")
        .spawn()
        .unwrap();
    let mut fixture = Fixture { dir, child };
    let socket = runtime.join("anton.sock");
    let start = Instant::now();
    while !socket.exists() {
        assert!(fixture.child.try_wait().unwrap().is_none(), "broker exited");
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    let cli = Command::new(env!("CARGO_BIN_EXE_anton"))
        .args(["scan", "sample"])
        .env("ANTON_RUNTIME_DIR", &runtime)
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let match_result: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(match_result["evidence"][0], "anton.diagnostic.sha256.v1");
    assert_eq!(
        fs::read(root.join("sample")).unwrap(),
        anton_engine::DIAGNOSTIC
    );
    assert_eq!(
        call(&socket, "/api/scan/file", r#"{"path":"ordinary"}"#).1["verdict"],
        "no_match"
    );
    for path in ["../outside", "link/outside", "/etc/passwd", "missing"] {
        let (status, reply) = call(
            &socket,
            "/api/scan/file",
            &serde_json::json!({"path":path}).to_string(),
        );
        assert_eq!(status, 422);
        assert_eq!(reply["complete"], false);
    }
    let (status, reply) = call(&socket, "/api/scan/quick", "");
    assert_eq!(status, 503);
    assert!(reply.get("scan_id").is_none());
    let (status, reply) = call(&socket, "/api/scan/full", "");
    assert_eq!(status, 202);
    let route = format!("/api/scan/jobs/{}", reply["job_id"].as_str().unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let progress = request(&socket, "GET", &route, "").1["progress"].clone();
        if progress["state"] != "running" {
            assert_eq!(progress["state"], "complete");
            assert_eq!(progress["files"], 2);
            assert_eq!(progress["matches"], 1);
            assert_eq!(progress["excluded"], 1);
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    let (_, history) = request(&socket, "GET", "/api/scans", "");
    assert_eq!(history["scans"].as_array().unwrap().len(), 4);
    assert!(!history.to_string().contains("ordinary"));
    fs::rename(&root, fixture.dir.join("previous")).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join("ordinary"), b"replacement root").unwrap();
    assert_eq!(
        request(&socket, "GET", "/api/status", "").1["root_status"],
        "degraded"
    );
    assert_eq!(
        call(&socket, "/api/scan/file", r#"{"path":"ordinary"}"#).0,
        422
    );
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    fixture.child = Command::new(env!("CARGO_BIN_EXE_anton_api"))
        .env("ANTON_RUNTIME_DIR", &runtime)
        .env_remove("ANTON_SCAN_ROOT")
        .spawn()
        .unwrap();
    let start = Instant::now();
    while UnixStream::connect(&socket).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        request(&socket, "GET", "/api/status", "").1["root_status"],
        "unconfigured"
    );
    assert_eq!(
        request(&socket, "GET", "/api/scans", "").1["scans"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(request(&socket, "DELETE", "/api/scans", "").0, 200);
    assert_eq!(
        request(&socket, "GET", "/api/scans", "").1["scans"],
        serde_json::json!([])
    );
}
