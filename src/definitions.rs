//! Offline-signed trust metadata and rule-pack activation. The installer owns the state directory.
use anyhow::{ensure, Context, Result};
use rsa::{
    pkcs8::DecodePublicKey,
    pss::{Signature, VerifyingKey},
    sha2::Sha256,
    signature::Verifier,
    PublicKey,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
pub const PIN: Option<&str> = option_env!("ANTON_DEFINITION_ROOT_PEM");
pub const MAX_STATE: u64 = 2 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub payload: String,
    pub signature: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u8,
    epoch: u64,
    expires: i64,
    min_release: u64,
    release_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    schema: u8,
    epoch: u64,
    sequence: u64,
    expires: i64,
    rules: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub policy: Signed,
    pub release: Option<Signed>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    high_water: u64,
    update: Update,
}

fn verify(key: &str, signed: &Signed) -> Result<()> {
    let pubkey = PublicKey::from_public_key_pem(key)?;
    let sig = Signature::try_from(signed.signature.as_slice())?;
    VerifyingKey::<Sha256>::new(pubkey).verify(signed.payload.as_bytes(), &sig)?;
    Ok(())
}
fn policy(root: &str, signed: &Signed) -> Result<Policy> {
    verify(root, signed)?;
    let p: Policy = serde_json::from_str(&signed.payload)?;
    ensure!(
        p.schema == 1 && p.epoch > 0 && p.release_keys.len() <= 4,
        "invalid trust metadata"
    );
    Ok(p)
}
impl Update {
    fn validate(&self, root: &str, now: i64) -> Result<(Policy, Option<Release>)> {
        let p = policy(root, &self.policy)?;
        ensure!(now < p.expires, "expired trust metadata");
        let Some(signed) = &self.release else {
            return Ok((p, None));
        };
        ensure!(
            p.release_keys.iter().any(|key| verify(key, signed).is_ok()),
            "untrusted release signature"
        );
        let r: Release = serde_json::from_str(&signed.payload)?;
        ensure!(
            r.schema == 1
                && r.epoch == p.epoch
                && r.sequence >= p.min_release
                && r.sequence > 0
                && now < r.expires,
            "expired, revoked, or incompatible definition release"
        );
        anton_engine::Pack::compile(r.rules.as_bytes()).map_err(anyhow::Error::msg)?;
        Ok((p, Some(r)))
    }
}
impl State {
    pub fn rules(&self, root: &str, now: i64) -> Result<String> {
        let (_, release) = self.update.validate(root, now)?;
        let r = release.context("no active definition release")?;
        ensure!(
            r.sequence == self.high_water,
            "invalid release high water mark"
        );
        Ok(r.rules)
    }
}
pub fn read_bounded(file: File) -> Result<Vec<u8>> {
    ensure!(file.metadata()?.is_file(), "expected regular file");
    let mut bytes = Vec::new();
    file.take(MAX_STATE + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_STATE, "definition size limit");
    Ok(bytes)
}
pub fn install(dir: &Path, root: &str, update: Update, now: i64) -> Result<()> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let (new_policy, r) = update.validate(root, now)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let active = dir.join("active.json");
    let mut high_water = 0;
    match File::open(&active) {
        Ok(f) => {
            let old: State = serde_json::from_slice(&read_bounded(f)?)?;
            let previous = policy(root, &old.update.policy)?;
            ensure!(new_policy.epoch >= previous.epoch, "trust rollback");
            if new_policy.epoch == previous.epoch {
                ensure!(
                    update.policy.payload == old.update.policy.payload,
                    "conflicting trust metadata"
                );
                if serde_json::to_vec(&update)? == serde_json::to_vec(&old.update)? {
                    return Ok(());
                }
                ensure!(r.is_some(), "revocation requires fresh trust metadata");
            }
            high_water = old.high_water;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    if let Some(r) = r {
        ensure!(r.sequence > high_water, "release rollback");
        high_water = r.sequence;
    }
    let state = State { high_water, update };
    let encoded = serde_json::to_vec(&state)?;
    ensure!(encoded.len() as u64 <= MAX_STATE, "definition size limit");
    let temp = dir.join("pending");
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .create(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    fs::rename(&temp, active)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Independent state per application-pinned root permits recovery after root compromise.
pub fn directory() -> std::path::PathBuf {
    use sha2::Digest;
    let base = Path::new("/var/lib/anton/definitions");
    base.join(format!(
        "{:x}",
        sha2::Sha256::digest(PIN.unwrap_or("").as_bytes())
    ))
}

pub fn active_snapshot() -> Result<Option<(File, anton_engine::Pack)>> {
    use std::io::Seek;
    let Some(root) = PIN else {
        return Ok(None);
    };
    let mut f = File::open(directory().join("active.json")).context("definitions unavailable")?;
    let pack = read_pack(f.try_clone()?, root)?;
    f.rewind()?;
    Ok(Some((f, pack)))
}

pub fn read_pack(f: File, root: &str) -> Result<anton_engine::Pack> {
    let state: State = serde_json::from_slice(&read_bounded(f)?)?;
    let rules = state.rules(root, jiff::Timestamp::now().as_second())?;
    anton_engine::Pack::compile(rules.as_bytes()).map_err(anyhow::Error::msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::{
        pkcs8::{EncodePublicKey, LineEnding},
        pss::SigningKey,
        signature::{RandomizedSigner, SignatureEncoding},
        PrivateKey,
    };
    use serde_json::{json, Value};
    fn key() -> (SigningKey<Sha256>, String) {
        let private = PrivateKey::new(&mut rand10::rng(), 2048).unwrap();
        let public = PublicKey::from(&private)
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        (SigningKey::new(private), public)
    }
    fn sign(key: &SigningKey<Sha256>, payload: Value) -> Signed {
        let payload = payload.to_string();
        let signature = key
            .sign_with_rng(&mut rand10::rng(), payload.as_bytes())
            .to_vec();
        Signed { payload, signature }
    }
    #[test]
    fn rotate_revoke_expire_and_reject_rollback_after_restart() {
        let dir = std::env::temp_dir().join(format!("anton-trust-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let (root, public) = key();
        let (release_a, key_a) = key();
        let (release_b, key_b) = key();
        let policy = |epoch, keys: Vec<&str>| {
            sign(
                &root,
                json!({"schema":1,"epoch":epoch,"expires":200,"min_release":1,"release_keys":keys}),
            )
        };
        let release = |signer: &SigningKey<Sha256>, epoch, sequence| {
            sign(
                signer,
                json!({"schema":1,"epoch":epoch,"expires":190,"sequence":sequence,"rules":include_str!("../engine/diagnostics.json")}),
            )
        };
        let p1 = policy(1, vec![&key_a]);
        let p2 = policy(2, vec![]);
        let p3 = policy(3, vec![&key_b]);
        let initial = || Update {
            policy: p1.clone(),
            release: Some(release(&release_a, 1, 1)),
        };
        let load = || {
            serde_json::from_slice::<State>(&fs::read(dir.join("active.json")).unwrap()).unwrap()
        };
        install(&dir, &public, initial(), 100).unwrap();
        assert!(load().rules(&public, 189).is_ok());
        assert!(load().rules(&public, 190).is_err());
        let mut tampered = initial();
        tampered.release.as_mut().unwrap().payload.push(' ');
        assert!(install(&dir, &public, tampered, 100).is_err());
        install(
            &dir,
            &public,
            Update {
                policy: p2,
                release: None,
            },
            100,
        )
        .unwrap();
        assert!(load().rules(&public, 100).is_err());
        assert!(install(&dir, &public, initial(), 100).is_err());
        for (signer, serial) in [(&release_b, 1), (&release_a, 2)] {
            assert!(install(
                &dir,
                &public,
                Update {
                    policy: p3.clone(),
                    release: Some(release(signer, 3, serial))
                },
                100
            )
            .is_err());
        }
        install(
            &dir,
            &public,
            Update {
                policy: p3,
                release: Some(release(&release_b, 3, 2)),
            },
            100,
        )
        .unwrap();
        assert!(load().rules(&public, 100).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }
}
