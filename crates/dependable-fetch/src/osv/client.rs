//! Which advisories apply to which package versions.
//!
//! For each package this asks OSV which advisories are filed under its name, fetches
//! those records, and matches the version against them locally. It also asks OSV the
//! direct question, "is this version affected?", and reports any difference between the
//! two answers: one of them is wrong, and neither is a safe thing to hide.
//!
//! Records are cached on disk by ID and reused only while OSV still reports the same
//! modification time, so the index is always fetched and a record never goes stale.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use dependable_core::semver::has_version_order;
use dependable_core::{Ecosystem, GapKind, result::Advisory};
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use moka::future::Cache;

use super::advisory::{advisory_from_wire, merge_aliases};
use super::matching::{Match, affects, canonical_name};
use super::snapshot::{Record, Snapshot};
use super::types::{BatchRequest, BatchResponse, Package, Query, VulnRef};
use crate::cache::now_secs;
use crate::error::FetchError;
use crate::registries::{read_body, text};
use crate::retry::retry_after;

const DEFAULT_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// Entries per batch request. OSV accepts 1000, and takes seconds over a single package
/// with a long history, so a batch is kept to what it answers comfortably.
const MAX_BATCH: usize = 200;

/// How long one request may take, in place of the shared client's shorter limit.
const TIMEOUT: Duration = Duration::from_secs(60);

/// How long after OSV failed every attempt a new request is refused without asking.
///
/// A run asks once per file, and each would otherwise wait out the same dead server.
const COOL_DOWN: Duration = Duration::from_secs(60);

/// Pages followed for one batch. Reaching it is an error, never a partial answer.
const MAX_PAGES: usize = 100;

/// Batches, and records, in flight at once.
const BATCHES: usize = 8;
const RECORDS: usize = 32;

/// One package version to look up.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OsvQuery {
    /// The package's ecosystem.
    pub ecosystem: Ecosystem,
    /// The package name.
    pub name: String,
    /// The exact version.
    pub version: String,
}

/// What is known about one [`OsvQuery`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Answer {
    /// The advisories that apply, one per vulnerability however many databases list it.
    pub advisories: Vec<Advisory>,
    /// Why the list above cannot be relied on to be complete.
    pub problem: Option<(GapKind, String)>,
}

/// A package, and a version or `None` for every advisory under its name.
type Ask = (Ecosystem, String, Option<String>);

/// Looks advisories up at OSV, or in a [`Snapshot`].
pub struct OsvClient {
    source: Source,
    /// Everything used so far, which is what [`OsvClient::snapshot`] returns.
    used: Mutex<Snapshot>,
}

enum Source {
    Live(Live),
    Replay(Snapshot),
}

struct Live {
    client: reqwest::Client,
    batch_url: String,
    answers: Cache<Ask, Arc<Vec<VulnRef>>>,
    disk: Option<PathBuf>,
    /// When OSV last failed every attempt, and how.
    down: Mutex<Option<(Instant, String)>>,
}

/// What a source holds about one query. `None` is "it was never asked".
struct Evidence {
    by_name: Option<Vec<Arc<Record>>>,
    by_version: Option<Vec<Arc<Record>>>,
}

impl OsvClient {
    /// A client against the public OSV API.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self::with_url(client, DEFAULT_BATCH_URL)
    }

    /// A client against another batch URL. Records are fetched from `vulns/<id>` beside it.
    #[must_use]
    pub fn with_url(client: reqwest::Client, batch_url: impl Into<String>) -> Self {
        Self::from_source(Source::Live(Live {
            client,
            batch_url: batch_url.into(),
            answers: Cache::builder()
                .time_to_live(Duration::from_secs(600))
                .max_capacity(100_000)
                .build(),
            disk: None,
            down: Mutex::default(),
        }))
    }

    /// A client that answers from `snapshot` and never makes a request.
    #[must_use]
    pub fn replay(snapshot: Snapshot) -> Self {
        Self::from_source(Source::Replay(snapshot))
    }

    fn from_source(source: Source) -> Self {
        Self {
            source,
            used: Mutex::default(),
        }
    }

    /// Keep fetched records in `dir` between runs.
    #[must_use]
    pub fn with_disk_cache(mut self, dir: PathBuf) -> Self {
        if let Source::Live(live) = &mut self.source {
            live.disk = Some(dir);
        }
        self
    }

    /// The data every answer so far came from. For a replay, the snapshot itself.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        match &self.source {
            Source::Live(_) => self.used().clone(),
            Source::Replay(snapshot) => snapshot.clone(),
        }
    }

    fn used(&self) -> MutexGuard<'_, Snapshot> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The advisories that apply to each query, in order.
    ///
    /// # Errors
    /// Returns a [`FetchError`] when any part of the data could not be fetched. There are
    /// no partial answers.
    pub async fn check(&self, queries: &[OsvQuery]) -> Result<Vec<Answer>, FetchError> {
        let queries: Vec<OsvQuery> = queries
            .iter()
            .map(|q| OsvQuery {
                name: canonical_name(q.ecosystem, &q.name),
                ..q.clone()
            })
            .collect();
        let evidence = match &self.source {
            Source::Live(live) => {
                live.is_up()?;
                let fetched = self.fetch(live, &queries).await;
                if let Err(error) = &fetched
                    && error.is_transient()
                {
                    *live.down() = Some((Instant::now(), error.to_string()));
                }
                fetched?
            }
            Source::Replay(snapshot) => queries.iter().map(|q| recall(snapshot, q)).collect(),
        };
        Ok(queries
            .iter()
            .zip(evidence)
            .map(|(query, evidence)| judge(query, evidence))
            .collect())
    }

    async fn fetch(&self, live: &Live, queries: &[OsvQuery]) -> Result<Vec<Evidence>, FetchError> {
        let asks: BTreeSet<(&str, usize, bool)> = queries
            .iter()
            .enumerate()
            .flat_map(|(i, q)| {
                [
                    (q.ecosystem.osv_name(), i, false),
                    (q.ecosystem.osv_name(), i, true),
                ]
            })
            .collect();
        let mut wanted: HashMap<Ask, Arc<Vec<VulnRef>>> = HashMap::new();
        let mut open: BTreeMap<(&str, String, Option<String>), Ask> = BTreeMap::new();
        for (ecosystem, i, exact) in asks {
            let q = &queries[i];
            let ask: Ask = (
                q.ecosystem,
                q.name.clone(),
                exact.then(|| q.version.clone()),
            );
            match live.answers.get(&ask).await {
                Some(hit) => {
                    wanted.insert(ask, hit);
                }
                None => {
                    open.insert((ecosystem, ask.1.clone(), ask.2.clone()), ask);
                }
            }
        }
        let open: Vec<Ask> = open.into_values().collect();
        let chunks: Vec<Vec<Ask>> = open.chunks(MAX_BATCH).map(<[Ask]>::to_vec).collect();
        let answered: Vec<Vec<Vec<VulnRef>>> = stream::iter(chunks)
            .map(|chunk| live.post(chunk))
            .buffered(BATCHES)
            .try_collect()
            .await?;
        for (ask, refs) in open.into_iter().zip(answered.into_iter().flatten()) {
            let refs = Arc::new(refs);
            live.answers.insert(ask.clone(), refs.clone()).await;
            wanted.insert(ask, refs);
        }

        let missing: BTreeMap<String, VulnRef> = {
            let used = self.used();
            wanted
                .values()
                .flat_map(|refs| refs.iter())
                .filter(|r| {
                    !used
                        .records
                        .get(&r.id)
                        .is_some_and(|held| r.describes(&held.vuln))
                })
                .map(|r| (r.id.clone(), r.clone()))
                .collect()
        };
        let fetched: Vec<Arc<Record>> = stream::iter(missing.into_values())
            .map(|r| live.record(r))
            .buffer_unordered(RECORDS)
            .try_collect()
            .await?;

        let mut used = self.used();
        if used.fetched_at == 0 {
            used.fetched_at = now_secs();
        }
        for record in fetched {
            used.records.insert(record.vuln.id.clone(), record);
        }
        for ((ecosystem, name, version), refs) in &wanted {
            let entry = used
                .packages
                .entry((ecosystem.osv_name(), name.clone()))
                .or_default();
            let ids: Vec<String> = refs.iter().map(|r| r.id.clone()).collect();
            match version {
                Some(version) => {
                    entry.versions.insert(version.clone(), ids);
                }
                None => entry.advisories = ids,
            }
        }
        Ok(queries.iter().map(|q| recall(&used, q)).collect())
    }
}

/// What `snapshot` holds about `query`.
fn recall(snapshot: &Snapshot, query: &OsvQuery) -> Evidence {
    let entry = snapshot
        .packages
        .get(&(query.ecosystem.osv_name(), query.name.clone()));
    let records = |ids: &Vec<String>| {
        ids.iter()
            .filter_map(|id| snapshot.records.get(id).cloned())
            .collect()
    };
    Evidence {
        by_name: entry.map(|entry| records(&entry.advisories)),
        by_version: entry
            .and_then(|entry| entry.versions.get(&query.version))
            .map(records),
    }
}

/// Match locally, and compare with what OSV itself said.
fn judge(query: &OsvQuery, evidence: Evidence) -> Answer {
    let OsvQuery {
        ecosystem,
        name,
        version,
    } = query;
    let Some(by_name) = evidence.by_name else {
        return Answer {
            problem: Some((
                GapKind::NotInSnapshot,
                "the snapshot does not cover this package".to_owned(),
            )),
            ..Answer::default()
        };
    };
    let stated: Option<BTreeMap<&str, &Arc<Record>>> =
        evidence.by_version.as_ref().map(|records| {
            records
                .iter()
                .filter(|r| r.vuln.withdrawn.is_none())
                .map(|r| (r.vuln.id.as_str(), r))
                .collect()
        });
    let mut problem = None;
    let mut applies: BTreeMap<&str, &Arc<Record>> = stated.clone().unwrap_or_default();
    if has_version_order(*ecosystem) {
        let mut extra = Vec::new();
        let mut unknown = Vec::new();
        for record in &by_name {
            let id = record.vuln.id.as_str();
            match affects(&record.vuln, *ecosystem, name, version) {
                Match::Yes => {
                    if stated.as_ref().is_some_and(|s| !s.contains_key(id)) {
                        extra.push(id);
                    }
                    applies.insert(id, record);
                }
                Match::No => {}
                Match::Unknown => unknown.push(id),
            }
        }
        let lacking: Vec<&str> = stated
            .iter()
            .flat_map(BTreeMap::keys)
            .copied()
            .filter(|id| {
                !unknown.contains(id)
                    && !by_name.iter().any(|r| {
                        r.vuln.id == *id
                            && affects(&r.vuln, *ecosystem, name, version) == Match::Yes
                    })
            })
            .collect();
        let mut differences = Vec::new();
        if !extra.is_empty() {
            differences.push(format!("OSV does not report {}", extra.join(", ")));
        }
        if !lacking.is_empty() {
            differences.push(format!("only OSV reports {}", lacking.join(", ")));
        }
        // Without OSV's own answer there is nothing to fall back on.
        if stated.is_none() && !unknown.is_empty() {
            differences.push(format!("cannot compare it with {}", unknown.join(", ")));
        }
        if !differences.is_empty() {
            problem = Some((
                GapKind::AdvisoryDisagreement,
                format!("the local match and OSV differ: {}", differences.join("; ")),
            ));
        }
    } else if stated.is_none() {
        problem = Some((
            GapKind::NotInSnapshot,
            "the snapshot does not cover this version".to_owned(),
        ));
    }
    let advisories = applies
        .into_values()
        .map(|record| advisory_from_wire(&record.vuln, *ecosystem, name))
        .collect();
    Answer {
        advisories: merge_aliases(advisories, *ecosystem),
        problem,
    }
}

impl Live {
    fn down(&self) -> MutexGuard<'_, Option<(Instant, String)>> {
        self.down.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_up(&self) -> Result<(), FetchError> {
        match &*self.down() {
            Some((at, error)) if at.elapsed() < COOL_DOWN => {
                Err(FetchError::Osv(format!("not asked again after: {error}")))
            }
            _ => Ok(()),
        }
    }

    /// Ask one batch, following every page, and return the answers in order.
    async fn post(&self, asks: Vec<Ask>) -> Result<Vec<Vec<VulnRef>>, FetchError> {
        let mut out: Vec<Vec<VulnRef>> = asks.iter().map(|_| Vec::new()).collect();
        // A list OSV cut short comes round again with the token it was given: a short
        // list is one with advisories missing.
        let mut open: Vec<(usize, Option<String>)> = (0..asks.len()).map(|i| (i, None)).collect();
        for _ in 0..MAX_PAGES {
            let parsed = self.page(&asks, &open).await?;
            let mut next = Vec::new();
            for ((i, _), result) in open.into_iter().zip(parsed.results) {
                for found in result.vulns {
                    if !out[i].iter().any(|held| held.id == found.id) {
                        out[i].push(found);
                    }
                }
                if let Some(token) = result.next_page_token.filter(|t| !t.is_empty()) {
                    next.push((i, Some(token)));
                }
            }
            if next.is_empty() {
                return Ok(out);
            }
            open = next;
        }
        Err(FetchError::Osv(format!(
            "querybatch still had more results after {MAX_PAGES} pages"
        )))
    }

    async fn page(
        &self,
        asks: &[Ask],
        open: &[(usize, Option<String>)],
    ) -> Result<BatchResponse, FetchError> {
        let body = BatchRequest {
            queries: open
                .iter()
                .map(|(i, page_token)| {
                    let (ecosystem, name, version) = &asks[*i];
                    Query {
                        version: version.clone(),
                        package: Package {
                            name: name.clone(),
                            ecosystem: ecosystem.osv_name().to_owned(),
                        },
                        page_token: page_token.clone(),
                    }
                })
                .collect(),
        };
        let parsed: BatchResponse = crate::retry::with_retry(|| async {
            let response = self
                .client
                .post(&self.batch_url)
                .timeout(TIMEOUT)
                .json(&body)
                .send()
                .await?;
            let text = body_of(response).await?;
            serde_json::from_str(&text).map_err(|e| FetchError::Osv(e.to_string()))
        })
        .await?;
        // One result per query, in order, is the API's contract. Any other count means
        // the answers cannot be matched to the questions.
        if parsed.results.len() != open.len() {
            return Err(FetchError::Osv(format!(
                "querybatch answered {} of {} queries",
                parsed.results.len(),
                open.len()
            )));
        }
        Ok(parsed)
    }

    /// One full record, from disk when what is there is the version OSV lists.
    async fn record(&self, wanted: VulnRef) -> Result<Arc<Record>, FetchError> {
        let id = &wanted.id;
        // The ID becomes a file name and part of a URL, and it came from a server.
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':');
        if id.is_empty() || id.starts_with('.') || !id.chars().all(plain) {
            return Err(FetchError::Osv(format!("{id:?} is not an advisory ID")));
        }
        let file = self
            .disk
            .as_ref()
            .map(|dir| dir.join(format!("{}.json", id.replace(':', "_"))));
        if let Some(file) = &file
            && let Ok(text) = tokio::fs::read_to_string(file).await
            && let Ok(record) = Record::parse(text, id)
            && wanted.describes(&record.vuln)
        {
            return Ok(Arc::new(record));
        }
        let base = self
            .batch_url
            .rsplit_once('/')
            .map_or(self.batch_url.as_str(), |(base, _)| base);
        let url = format!("{base}/vulns/{id}");
        let text = crate::retry::with_retry(|| async {
            body_of(self.client.get(&url).timeout(TIMEOUT).send().await?).await
        })
        .await?;
        let record = Record::parse(text, id)?;
        if let Some(file) = file {
            store(&file, record.raw.get()).await;
        }
        Ok(Arc::new(record))
    }
}

async fn body_of(response: reqwest::Response) -> Result<String, FetchError> {
    if !response.status().is_success() {
        return Err(FetchError::OsvStatus {
            code: response.status().as_u16(),
            retry_after: retry_after(response.headers()),
        });
    }
    let body = read_body(response)
        .await?
        .ok_or_else(|| FetchError::Osv("the answer is too long to read".to_owned()))?;
    Ok(text(&body).into_owned())
}

/// Write `text` to `file` whole or not at all. Failing costs a request next time.
async fn store(file: &std::path::Path, text: &str) {
    let Some(dir) = file.parent() else { return };
    let partial = file.with_extension(format!("{}.tmp", std::process::id()));
    if tokio::fs::create_dir_all(dir).await.is_ok()
        && tokio::fs::write(&partial, text).await.is_ok()
        && tokio::fs::rename(&partial, file).await.is_err()
    {
        let _ = tokio::fs::remove_file(&partial).await;
    }
}
