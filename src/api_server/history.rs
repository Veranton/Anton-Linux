//! Per-user bounded history. Only scan summaries enter the database.
use anyhow::{ensure, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub timestamp: i64,
    pub verdict: String,
    pub complete: bool,
    pub bytes_inspected: u64,
    pub evidence: Vec<String>,
    pub definition_version: String,
    pub engine_version: String,
    pub reason: Option<String>,
    #[serde(default)]
    pub zip_header_mismatch: bool,
}

pub struct History {
    db: Connection,
}
impl History {
    pub fn load(path: &Path) -> Result<Self> {
        let dbpath = path.with_extension("sqlite");
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dbpath)?;
        let mut db = Connection::open(dbpath)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, summary TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS scans_at ON scans(at);")?;
        let version: u32 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            let tx = db.transaction()?;
            match File::open(path) {
                Ok(f) => {
                    ensure!(
                        f.metadata()?.is_file() && f.metadata()?.len() <= 4 * 1024 * 1024,
                        "invalid legacy history"
                    );
                    let old: Vec<Record> = serde_json::from_reader(f)?;
                    for record in old {
                        tx.execute(
                            "INSERT INTO scans(id,at,summary) VALUES(?,?,?)",
                            params![
                                i64::try_from(record.id)?,
                                record.timestamp,
                                serde_json::to_string(&record)?
                            ],
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            tx.execute_batch("PRAGMA user_version=1")?;
            tx.commit()?;
        } else {
            ensure!(version == 1, "unsupported history version");
        }
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let mut store = Self { db };
        store.expire()?;
        Ok(store)
    }
    pub fn expire(&mut self) -> Result<()> {
        self.db.execute(
            "DELETE FROM scans WHERE at < ?",
            [jiff::Timestamp::now().as_second() - 7 * 24 * 3600],
        )?;
        Ok(())
    }
    pub fn clear(&mut self) -> Result<()> {
        self.db.execute("DELETE FROM scans", [])?;
        self.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }
    pub fn list(&mut self) -> Result<Vec<Record>> {
        self.expire()?;
        let mut query = self
            .db
            .prepare("SELECT id,summary FROM scans ORDER BY id DESC LIMIT 1000")?;
        let mut rows = query.query([])?;
        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let raw: String = row.get(1)?;
            let mut r: Record = serde_json::from_str(&raw)?;
            r.id = u64::try_from(row.get::<_, i64>(0)?)?;
            records.push(r);
        }
        Ok(records)
    }
    pub fn append(&mut self, r: &anton_engine::Finding) -> Result<u64> {
        let now = jiff::Timestamp::now().as_second();
        let record = Record {
            id: 0,
            timestamp: now,
            verdict: r.verdict.clone(),
            complete: r.complete,
            bytes_inspected: r.bytes_inspected,
            evidence: r.evidence.clone(),
            engine_version: r.engine_version.clone(),
            definition_version: r.definition_version.clone(),
            reason: r.reason.clone(),
            zip_header_mismatch: r.zip_header_mismatch,
        };
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO scans(at,summary) VALUES(?,?)",
            params![now, serde_json::to_string(&record)?],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM scans WHERE id <= ? OR at < ?",
            params![id - 1000, now - 7 * 24 * 3600],
        )?;
        tx.commit()?;
        Ok(id as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_capacity_and_deletion_survive_restart() {
        let dir = std::env::temp_dir().join(format!("anton-history-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("records.json");
        let mut history = History::load(&path).unwrap();
        let finding = anton_engine::inspect(&b"ordinary"[..]).unwrap();
        for _ in 0..1002 {
            history.append(&finding).unwrap();
        }
        let records = history.list().unwrap();
        assert_eq!(records.len(), 1000);
        assert_eq!(records.last().unwrap().id, 3);
        history
            .db
            .execute("UPDATE scans SET at=0 WHERE id=3", [])
            .unwrap();
        drop(history);
        let mut history = History::load(&path).unwrap();
        assert_eq!(history.list().unwrap().len(), 999);
        history.clear().unwrap();
        drop(history);
        let mut history = History::load(&path).unwrap();
        assert!(history.list().unwrap().is_empty());
        assert_eq!(history.append(&finding).unwrap(), 1003);
        drop(history);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
