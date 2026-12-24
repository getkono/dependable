//! The advisory data one run used: hashed, and able to be saved and replayed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dependable_core::Ecosystem;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};

use super::types::Vuln;
use crate::error::FetchError;

/// The layout this version writes, and the only one it reads.
const FORMAT: u32 = 1;

/// One advisory as it was served, and as it was parsed.
#[derive(Debug)]
pub(crate) struct Record {
    pub(crate) raw: Box<RawValue>,
    pub(crate) vuln: Vuln,
}

impl Record {
    /// Parse a served record, checking it is the one that was asked for.
    pub(crate) fn parse(text: String, id: &str) -> Result<Self, FetchError> {
        let bad = |why: String| FetchError::Osv(format!("advisory {id} {why}"));
        let vuln: Vuln =
            serde_json::from_str(&text).map_err(|e| bad(format!("could not be parsed: {e}")))?;
        if vuln.id != id {
            return Err(bad(format!("was answered with {}", vuln.id)));
        }
        let raw = RawValue::from_string(text).map_err(|e| bad(format!("is not JSON: {e}")))?;
        Ok(Self { raw, vuln })
    }

    fn sha256(&self) -> String {
        hex(&Sha256::digest(self.raw.get().as_bytes()))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What is known about one package.
#[derive(Debug, Clone, Default)]
pub(crate) struct Entry {
    /// Every advisory filed under its name.
    pub(crate) advisories: Vec<String>,
    /// OSV's own answer for each version it was asked about.
    pub(crate) versions: BTreeMap<String, Vec<String>>,
}

/// The advisory data a run fetched: which packages were asked about, what OSV answered,
/// and the full records.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// When the first of it was fetched, in seconds since 1970.
    pub fetched_at: u64,
    pub(crate) packages: BTreeMap<(&'static str, String), Entry>,
    pub(crate) records: BTreeMap<String, Arc<Record>>,
}

#[derive(Serialize, Deserialize)]
struct FileDto {
    format: u32,
    fetched_at: u64,
    sha256: String,
    packages: Vec<PackageDto>,
    advisories: Vec<RecordDto>,
}

#[derive(Serialize, Deserialize)]
struct PackageDto {
    ecosystem: String,
    name: String,
    advisories: Vec<String>,
    versions: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize, Deserialize)]
struct RecordDto {
    sha256: String,
    record: Box<RawValue>,
}

impl Snapshot {
    /// The SHA-256 of everything in it except when it was fetched, so two runs that used
    /// the same data print the same hash.
    #[must_use]
    pub fn sha256(&self) -> String {
        let mut hash = Sha256::new();
        // Lengths first, so no two different contents feed the hash the same bytes.
        let mut feed = |text: &str| {
            hash.update((text.len() as u64).to_le_bytes());
            hash.update(text.as_bytes());
        };
        let list = |ids: &[String], feed: &mut dyn FnMut(&str)| {
            let ids: BTreeSet<&String> = ids.iter().collect();
            feed(&ids.len().to_string());
            ids.into_iter().for_each(|id| feed(id));
        };
        for ((ecosystem, name), entry) in &self.packages {
            feed("package");
            feed(ecosystem);
            feed(name);
            list(&entry.advisories, &mut feed);
            for (version, ids) in &entry.versions {
                feed("version");
                feed(version);
                list(ids, &mut feed);
            }
        }
        for (id, record) in &self.records {
            feed("advisory");
            feed(id);
            feed(&record.sha256());
        }
        hex(&hash.finalize())
    }

    /// How many packages it covers.
    #[must_use]
    pub fn package_count(&self) -> usize {
        self.packages.len()
    }

    /// The JSON document [`Snapshot::from_json`] reads back.
    ///
    /// # Errors
    /// Returns [`FetchError::Osv`] if it cannot be serialized.
    pub fn to_json(&self) -> Result<String, FetchError> {
        let file = FileDto {
            format: FORMAT,
            fetched_at: self.fetched_at,
            sha256: self.sha256(),
            packages: self
                .packages
                .iter()
                .map(|((ecosystem, name), entry)| PackageDto {
                    ecosystem: (*ecosystem).to_owned(),
                    name: name.clone(),
                    advisories: entry.advisories.clone(),
                    versions: entry.versions.clone(),
                })
                .collect(),
            advisories: self
                .records
                .values()
                .map(|record| RecordDto {
                    sha256: record.sha256(),
                    record: record.raw.clone(),
                })
                .collect(),
        };
        serde_json::to_string_pretty(&file).map_err(|e| FetchError::Osv(e.to_string()))
    }

    /// Read a saved snapshot, verifying every hash in it.
    ///
    /// # Errors
    /// Returns [`FetchError::Osv`] when it is not a snapshot this version reads, has been
    /// changed since it was written, or names an advisory it does not hold.
    pub fn from_json(text: &str) -> Result<Self, FetchError> {
        let bad = |why: String| FetchError::Osv(format!("this snapshot {why}"));
        let file: FileDto =
            serde_json::from_str(text).map_err(|e| bad(format!("could not be parsed: {e}")))?;
        if file.format != FORMAT {
            return Err(bad(format!(
                "has format {}, and this version reads format {FORMAT}",
                file.format
            )));
        }
        let mut snapshot = Self {
            fetched_at: file.fetched_at,
            ..Self::default()
        };
        for dto in file.advisories {
            let id = serde_json::from_str::<Vuln>(dto.record.get())
                .map_err(|e| bad(format!("holds an unreadable advisory: {e}")))?
                .id;
            let record = Record::parse(dto.record.get().to_owned(), &id)?;
            if record.sha256() != dto.sha256 {
                return Err(bad(format!(
                    "was changed: advisory {id} does not match its hash"
                )));
            }
            snapshot.records.insert(id, Arc::new(record));
        }
        for dto in file.packages {
            let ecosystem = Ecosystem::from_osv_name(&dto.ecosystem)
                .ok_or_else(|| bad(format!("names an unknown ecosystem, {}", dto.ecosystem)))?;
            let named = dto.advisories.iter().chain(dto.versions.values().flatten());
            for id in named {
                if !snapshot.records.contains_key(id) {
                    return Err(bad(format!("names {id} and does not hold it")));
                }
            }
            let entry = Entry {
                advisories: dto.advisories,
                versions: dto.versions,
            };
            snapshot
                .packages
                .insert((ecosystem.osv_name(), dto.name), entry);
        }
        if snapshot.sha256() != file.sha256 {
            return Err(bad(
                "was changed: its contents do not match its hash".to_owned()
            ));
        }
        Ok(snapshot)
    }
}
