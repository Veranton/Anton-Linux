//! Bounded read-only inspection. The built-in pack contains diagnostic evidence only.
mod pack;
pub use pack::Pack;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read};
use std::sync::OnceLock;

pub const DIAGNOSTIC: &[u8] = b"Anton harmless diagnostic fixture v1\n";
pub const LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct MemberHit {
    pub rule_id: String,
    pub member_indices: Vec<u16>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Finding {
    pub engine_version: String,
    pub definition_version: String,
    pub verdict: String,
    pub complete: bool,
    pub bytes_inspected: u64,
    pub evidence: Vec<String>,
    pub reason: Option<String>,
    #[serde(default)]
    pub zip_header_mismatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberHit>,
}

/// All reads, including the byte used to distinguish exact-limit inputs, are bounded.
pub fn inspect(input: impl Read) -> io::Result<Finding> {
    inspect_with_pack(input, diagnostic_pack())
}

pub fn diagnostic_pack() -> &'static Pack {
    static PACK: OnceLock<Pack> = OnceLock::new();
    PACK.get_or_init(|| {
        Pack::compile(include_bytes!("../diagnostics.json"))
            .expect("bundled diagnostic definitions")
    })
}

pub fn inspect_report_only(source: impl Read, pack: &Pack) -> io::Result<Finding> {
    let mut input = BufReader::new(source);
    let reason = match pack::FileType::identify(input.fill_buf()?) {
        Some(pack::FileType::Zip) => "archive_uninspected",
        Some(pack::FileType::MachO) => "macho_uninspected",
        _ => return inspect_with_pack(input, pack),
    };
    let mut finding = inspect_with_pack(input, pack)?;
    finding.complete = false;
    if finding.evidence.is_empty() {
        finding.verdict = "unknown".into();
    }
    finding.reason = Some(reason.into());
    Ok(finding)
}

pub fn inspect_with_pack(mut input: impl Read, pack: &Pack) -> io::Result<Finding> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 32768 + pack.overlap];
    let mut carry = 0;
    let mut count = 0u64;
    let mut prefix = Vec::with_capacity(4);
    let mut hits = vec![false; pack.patterns.len()];
    let complete = loop {
        let capacity = (LIMIT - count).min(32768) as usize;
        let mut probe = [0u8];
        let dst = if capacity == 0 {
            &mut probe[..]
        } else {
            &mut buffer[carry..carry + capacity]
        };
        let read = match input.read(dst) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if read == 0 {
            break true;
        }
        if capacity == 0 {
            break false;
        }
        prefix.extend_from_slice(&buffer[carry..carry + read.min(4 - prefix.len())]);
        digest.update(&buffer[carry..carry + read]);
        let end = carry + read;
        if let Some(matcher) = &pack.matcher {
            for m in matcher.find_overlapping_iter(&buffer[..end]) {
                let index = m.pattern().as_usize();
                let start = count - carry as u64 + m.start() as u64;
                if m.end() > carry && pack.patterns[index].1.is_none_or(|offset| offset == start) {
                    hits[index] = true;
                }
            }
        }
        count += read as u64;
        carry = end.min(pack.overlap);
        buffer.copy_within(end - carry..end, 0);
    };
    let hash: [u8; 32] = digest.finalize().into();
    let mut evidence: Vec<_> = if complete {
        pack.hash_hits(hash).cloned().collect()
    } else {
        Vec::new()
    };
    let file_type = pack::FileType::identify(&prefix);
    evidence.extend(
        pack.patterns
            .iter()
            .zip(hits)
            .filter(|((_, _, expected), hit)| *hit && expected.is_none_or(|t| Some(t) == file_type))
            .map(|((id, _, _), _)| id.clone()),
    );
    Ok(Finding {
        engine_version: env!("CARGO_PKG_VERSION").into(),
        definition_version: pack.version.clone(),
        verdict: if !evidence.is_empty() {
            "match"
        } else if complete {
            "no_match"
        } else {
            "unknown"
        }
        .into(),
        complete,
        bytes_inspected: count,
        evidence,
        zip_header_mismatch: false,
        members: Vec::new(),
        reason: (!complete).then(|| "size_limit".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_requires_the_whole_file() {
        assert_eq!(inspect(DIAGNOSTIC).unwrap().evidence.len(), 1);
        assert_eq!(inspect(&DIAGNOSTIC[1..]).unwrap().verdict, "no_match");
        assert!(!inspect(io::repeat(0)).unwrap().complete);
    }

    #[test]
    fn recognized_but_uninspected_formats_report_incomplete_coverage() {
        for (bytes, reason) in [
            (b"PK\x03\x04".as_slice(), "archive_uninspected"),
            (b"\xfe\xed\xfa\xcf".as_slice(), "macho_uninspected"),
        ] {
            let finding = inspect_report_only(bytes, diagnostic_pack()).unwrap();
            assert!(!finding.complete);
            assert_eq!(finding.verdict, "unknown");
            assert_eq!(finding.reason.as_deref(), Some(reason));
            assert!(
                decode_response(&serde_json::to_vec(&finding).unwrap(), diagnostic_pack()).is_ok()
            );
        }
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    #[test]
    fn overlapping_rules_keep_absolute_offsets_across_reads() {
        let pack = Pack::compile(br#"{"schema":1,"version":"test","rules":[{"id":"cross","pattern_hex":"414243","offset":32767},{"id":"suffix","pattern_hex":"4243"},{"id":"wrong","pattern_hex":"4243","offset":8}]}"#).unwrap();
        let mut bytes = vec![0; 32767];
        bytes.extend(b"ABC");
        assert_eq!(
            inspect_with_pack(&bytes[..], &pack).unwrap().evidence,
            ["cross", "suffix"]
        );
    }
}

/// A worker cannot introduce production rule IDs or claim inspection outside its budget.
pub fn decode_response(bytes: &[u8], pack: &Pack) -> io::Result<Finding> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid diagnostic worker result",
        )
    };
    if bytes.len() > 32768 {
        return Err(invalid());
    }
    let finding: Finding = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let expected_verdict = if !finding.evidence.is_empty() {
        "match"
    } else if finding.complete {
        "no_match"
    } else {
        "unknown"
    };
    if finding.engine_version != env!("CARGO_PKG_VERSION")
        || finding.definition_version != pack.version
        || finding.verdict != expected_verdict
        || finding.bytes_inspected > LIMIT
        || finding.evidence.len() > pack.hashes.len() + pack.patterns.len()
        || finding.evidence.iter().any(|id| {
            !pack.hashes.iter().any(|(r, _)| r == id)
                && !pack.patterns.iter().any(|(r, _, _)| r == id)
        })
        || finding.members.len() > 32
        || finding.members.iter().any(|m| {
            m.member_indices.is_empty()
                || m.member_indices.len() > 3
                || m.member_indices.iter().any(|i| *i >= 256)
                || !finding.evidence.contains(&m.rule_id)
        })
        || (finding.reason.as_deref() == Some("archive_header_mismatch")
            && !finding.zip_header_mismatch)
        || (finding.complete && (finding.reason.is_some() || finding.zip_header_mismatch))
        || (!finding.complete
            && !matches!(
                finding.reason.as_deref(),
                Some(
                    "size_limit"
                        | "archive_limit"
                        | "archive_header_mismatch"
                        | "archive_unreadable"
                        | "archive_uninspected"
                        | "macho_uninspected"
                        | "macho_invalid"
                        | "macho_size_limit"
                )
            ))
        || (finding.reason.as_deref() == Some("size_limit") && finding.bytes_inspected != LIMIT)
    {
        return Err(invalid());
    }
    Ok(finding)
}

#[cfg(test)]
mod type_tests {
    use super::*;
    #[test]
    fn typed_rules_require_content_magic() {
        let pack=Pack::compile(br#"{"schema":1,"version":"typed","rules":[{"id":"marker","file_type":"elf","pattern_hex":"4142","offset":4}]}"#).unwrap();
        assert!(inspect_with_pack(&b"TEXTAB"[..], &pack)
            .unwrap()
            .evidence
            .is_empty());
        assert_eq!(
            inspect_with_pack(&b"\x7fELFAB"[..], &pack)
                .unwrap()
                .evidence,
            ["marker"]
        );
    }
}

#[cfg(test)]
mod eicar_tests {
    use super::*;
    #[test]
    fn canonical_eicar_file_has_its_own_diagnostic_rule() {
        let canonical = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        assert_eq!(
            inspect(&canonical[..]).unwrap().evidence,
            ["anton.diagnostic.eicar.sha256"]
        );
        assert!(inspect(&canonical[..67]).unwrap().evidence.is_empty());
    }
}
