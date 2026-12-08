use aho_corasick::AhoCorasick;
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    schema: u8,
    version: String,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    sha256: Option<String>,
    pattern_hex: Option<String>,
    offset: Option<u64>,
    file_type: Option<FileType>,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileType {
    Zip,
    MachO,
    Elf,
    Mz,
}

impl FileType {
    pub(crate) fn identify(prefix: &[u8]) -> Option<Self> {
        if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
            Some(Self::Zip)
        } else if prefix
            .get(..4)
            .and_then(|bytes| bytes.try_into().ok())
            .is_some_and(|magic| {
                matches!(
                    u32::from_be_bytes(magic),
                    0xfeedface
                        | 0xfeedfacf
                        | 0xcefaedfe
                        | 0xcffaedfe
                        | 0xcafebabe
                        | 0xbebafeca
                        | 0xcafebabf
                        | 0xbfbafeca
                )
            })
        {
            Some(Self::MachO)
        } else if prefix.starts_with(b"\x7fELF") {
            Some(Self::Elf)
        } else if prefix.starts_with(b"MZ") {
            Some(Self::Mz)
        } else {
            None
        }
    }
}
pub struct Pack {
    pub(crate) version: String,
    fingerprint: [u8; 32],
    pub(crate) hashes: Vec<(String, [u8; 32])>,
    pub(crate) patterns: Vec<(String, Option<u64>, Option<FileType>)>,
    pub(crate) matcher: Option<AhoCorasick>,
    pub(crate) overlap: usize,
}

fn decode(hex: &str) -> Result<Vec<u8>, String> {
    if hex.is_empty()
        || hex.len() > 512
        || !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("expected 1 to 256 hexadecimal bytes".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

impl Pack {
    pub(crate) fn hash_hits(&self, hash: [u8; 32]) -> impl Iterator<Item = &String> {
        let start = self.hashes.partition_point(|(_, value)| *value < hash);
        self.hashes[start..]
            .iter()
            .take_while(move |(_, value)| *value == hash)
            .map(|(id, _)| id)
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
    /// Validate a bounded rule source. Callers control which sources are trusted.
    pub fn compile(source: &[u8]) -> Result<Self, String> {
        if source.len() > 256 * 1024 {
            return Err("definition size limit".into());
        }
        use sha2::Digest;
        let fingerprint = sha2::Sha256::digest(source).into();
        let source: Source = serde_json::from_slice(source).map_err(|e| e.to_string())?;
        if source.schema != 1
            || source.rules.is_empty()
            || source.rules.len() > 256
            || source.version.is_empty()
            || source.version.len() > 64
        {
            return Err("invalid pack header".into());
        }
        let mut ids = HashSet::new();
        let mut hashes = Vec::new();
        let mut patterns = Vec::new();
        let mut needles = Vec::new();
        for rule in source.rules {
            if rule.id.is_empty()
                || rule.id.len() > 64
                || !rule
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !ids.insert(rule.id.clone())
            {
                return Err("invalid or duplicate rule ID".into());
            }
            match (rule.sha256, rule.pattern_hex) {
                (Some(hex), None) if rule.offset.is_none() && rule.file_type.is_none() => {
                    hashes.push((
                        rule.id,
                        decode(&hex)?
                            .try_into()
                            .map_err(|_| "SHA-256 requires 32 bytes")?,
                    ));
                }
                (None, Some(hex)) => {
                    needles.push(decode(&hex)?);
                    patterns.push((rule.id, rule.offset, rule.file_type));
                }
                _ => return Err("expected exactly one supported matcher".into()),
            }
        }
        hashes.sort_by_key(|(_, digest)| *digest);
        let overlap = needles.iter().map(Vec::len).max().unwrap_or(1) - 1;
        let matcher = if needles.is_empty() {
            None
        } else {
            Some(AhoCorasick::new(&needles).map_err(|e| e.to_string())?)
        };
        Ok(Self {
            version: source.version,
            fingerprint,
            hashes,
            patterns,
            matcher,
            overlap,
        })
    }
}
