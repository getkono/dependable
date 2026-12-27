//! Retry with exponential backoff for transient registry and OSV failures.
//!
//! Every fetcher previously treated 403, 429, 500 and a timeout identically: one
//! attempt, then a per-package error. With `concurrency` defaulting to 20 against
//! registries that rate-limit, a large monorepo reliably provoked 429s — and a
//! rate-limited package became `DependencyStatus::Error`, which `--fail-on vulnerable`
//! ignored and the vulnerability scan skipped entirely. A transient failure turned into
//! a silently unaudited dependency.

use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use reqwest::header::{HeaderMap, RETRY_AFTER};

use crate::cache::now_secs;
use crate::error::FetchError;

/// How many times an operation is attempted in total.
const MAX_ATTEMPTS: u32 = 4;

/// Delay before the second attempt; tripled for each one after.
const BASE_DELAY: Duration = Duration::from_millis(250);

/// The most one operation waits between its attempts altogether, before jitter. A server
/// that asks for more is not asked again: any sooner, and it would refuse again.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// The most a delay is lengthened by, as a fraction of it, so that requests refused
/// together do not come back together.
const JITTER: f64 = 0.25;

/// How long the server asked to be left alone: a number of seconds or an HTTP date.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let seconds = match value.parse::<u64>() {
        Ok(seconds) => seconds,
        Err(_) => http_date(value)?.saturating_sub(now_secs()),
    };
    Some(Duration::from_secs(seconds))
}

/// Unix seconds of a date such as `Wed, 21 Oct 2015 07:28:00 GMT`, the one form of HTTP
/// date servers still send.
fn http_date(text: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = parts[..] else {
        return None;
    };
    let month = MONTHS.iter().position(|known| *known == month)? as u64;
    let (day, year) = (day.parse::<u64>().ok()?, year.parse::<u64>().ok()?);
    let clock: Vec<u64> = time
        .split(':')
        .map(|part| part.parse().ok())
        .collect::<Option<_>>()?;
    let [hours, minutes, seconds] = clock[..] else {
        return None;
    };
    if !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    if hours > 23 || minutes > 59 || seconds > 60 {
        return None;
    }
    // Counted in years that start in March, so that a leap day comes last.
    let (year, month) = if month < 2 {
        (year - 1, month + 10)
    } else {
        (year, month - 2)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1;
    // 719,468 days lie between 1 March of year 0 and the epoch.
    Some((days - 719_468) * 86_400 + hours * 3_600 + minutes * 60 + seconds)
}

/// `delay`, lengthened by up to [`JITTER`] of it. `random` is from 0 to 1.
fn jittered(delay: Duration, random: f64) -> Duration {
    delay + delay.mul_f64(JITTER * random)
}

/// A number from 0 to 1. Every [`RandomState`] hashes differently, which is as random as
/// spreading requests out needs.
fn random() -> f64 {
    RandomState::new().hash_one(()) as f64 / u64::MAX as f64
}

/// Run `operation`, retrying while it fails transiently.
///
/// Only [`FetchError::is_transient`] failures are retried: a 404 is an answer, and
/// repeating it wastes the user's time to reach the same conclusion. A server that says
/// how long to wait is not asked again before that.
pub(crate) async fn with_retry<F, Fut, T>(mut operation: F) -> Result<T, FetchError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, FetchError>>,
{
    let mut backoff = BASE_DELAY;
    let mut waited = Duration::ZERO;
    let mut timed_out = false;
    for attempt in 1..MAX_ATTEMPTS {
        match operation().await {
            // Each of these already cost a full time limit, so a server that never
            // answers gets a second chance and no third.
            Err(error)
                if timed_out
                    && error
                        .transport()
                        .is_some_and(|e| e.is_timeout() && !e.is_connect()) =>
            {
                return Err(error);
            }
            Err(error) if error.is_transient() => {
                let delay = backoff.max(error.retry_after().unwrap_or_default());
                waited = waited.saturating_add(delay);
                if waited > MAX_WAIT {
                    return Err(error);
                }
                timed_out |= error.transport().is_some_and(reqwest::Error::is_timeout);
                tracing::debug!(attempt, ?delay, %error, "transient fetch failure; retrying");
                tokio::time::sleep(jittered(delay, random())).await;
                backoff *= 3;
            }
            settled => return settled,
        }
    }
    // The final attempt's result stands, transient or not.
    operation().await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    fn status(code: u16) -> FetchError {
        FetchError::Status {
            code,
            package: "pkg".to_owned(),
            retry_after: None,
        }
    }

    fn osv_status(code: u16) -> FetchError {
        FetchError::OsvStatus {
            code,
            retry_after: None,
        }
    }

    fn limited(seconds: u64) -> FetchError {
        FetchError::OsvStatus {
            code: 429,
            retry_after: Some(Duration::from_secs(seconds)),
        }
    }

    /// Both forms of the header are read, and anything else is as if it were not there.
    #[test]
    fn retry_after_is_read_as_seconds_or_a_date() {
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, value.parse().unwrap());
            retry_after(&headers)
        };
        assert_eq!(read("10"), Some(Duration::from_secs(10)));
        assert_eq!(
            read("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO),
            "a date that has passed"
        );
        assert!(read("Fri, 31 Dec 9999 23:59:59 GMT") > Some(MAX_WAIT));
        for unreadable in ["", "-1", "soon", "Wed, 21 Oct 2015 07:28 GMT"] {
            assert_eq!(read(unreadable), None, "{unreadable:?}");
        }
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }

    #[test]
    fn an_http_date_is_converted_to_unix_seconds() {
        for (text, seconds) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Tue, 29 Feb 2000 23:59:59 GMT", 951_868_799),
            ("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_480),
            ("Fri, 01 Mar 2024 00:00:00 GMT", 1_709_251_200),
        ] {
            assert_eq!(http_date(text), Some(seconds), "{text}");
        }
    }

    /// Jitter only ever adds, so no request goes out before the server allows it.
    #[test]
    fn jitter_lengthens_a_delay_and_never_shortens_it() {
        let delay = Duration::from_secs(8);
        assert_eq!(jittered(delay, 0.0), delay);
        assert_eq!(jittered(delay, 1.0), Duration::from_secs(10));
        let drawn: Vec<f64> = (0..32).map(|_| random()).collect();
        assert!(drawn.iter().all(|r| (0.0..=1.0).contains(r)), "{drawn:?}");
        assert!(drawn.iter().any(|r| *r != drawn[0]), "{drawn:?}");
    }

    /// The backoff alone would come back after a quarter of a second.
    #[tokio::test]
    async fn a_server_is_not_asked_again_before_it_allows() {
        let calls = AtomicU32::new(0);
        let started = std::time::Instant::now();
        let result = with_retry(|| async {
            match calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err(limited(1)),
                _ => Ok(started.elapsed()),
            }
        })
        .await;
        assert!(result.unwrap() >= Duration::from_secs(1));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Asked for longer than a run should wait, it stops there and then.
    #[tokio::test]
    async fn a_wait_beyond_the_cap_is_not_started() {
        for seconds in [MAX_WAIT.as_secs() + 1, u64::MAX] {
            let calls = AtomicU32::new(0);
            let result: Result<(), _> = with_retry(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(limited(seconds))
            })
            .await;
            assert!(matches!(
                result,
                Err(FetchError::OsvStatus { code: 429, .. })
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    /// Rate limits and server faults are retried; every answer a registry means is not.
    #[test]
    fn only_rate_limits_and_server_faults_are_transient() {
        for code in [429, 500, 502, 503, 599] {
            assert!(status(code).is_transient(), "{code}");
            assert!(osv_status(code).is_transient(), "osv {code}");
        }
        for code in [400, 401, 403, 404, 410, 451] {
            assert!(!status(code).is_transient(), "{code}");
            assert!(!osv_status(code).is_transient(), "osv {code}");
        }
        assert!(!FetchError::NotFound("pkg".to_owned()).is_transient());
        assert!(
            !FetchError::Decode {
                package: "pkg".to_owned(),
                detail: "bad".to_owned(),
            }
            .is_transient()
        );
        assert!(!FetchError::Osv("short body".to_owned()).is_transient());
    }

    /// A transient failure followed by an answer yields the answer, on the second try.
    #[tokio::test]
    async fn a_transient_failure_is_retried_until_it_answers() {
        let calls = AtomicU32::new(0);
        let result = with_retry(|| async {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(status(503))
            } else {
                Ok(7)
            }
        })
        .await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// A 404 is an answer, and is returned after one attempt.
    #[tokio::test]
    async fn a_not_found_is_not_retried() {
        let calls = AtomicU32::new(0);
        let result: Result<(), _> = with_retry(|| async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(FetchError::NotFound("pkg".to_owned()))
        })
        .await;
        assert!(matches!(result, Err(FetchError::NotFound(_))));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// A failure that never clears is attempted exactly `MAX_ATTEMPTS` times, and the
    /// last error is what the caller sees.
    #[tokio::test]
    async fn a_persistent_transient_failure_stops_at_the_attempt_bound() {
        let calls = AtomicU32::new(0);
        let result: Result<(), _> = with_retry(|| async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(status(429))
        })
        .await;
        assert!(matches!(result, Err(FetchError::Status { code: 429, .. })));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_ATTEMPTS);
    }

    /// A server that takes the request and never answers is asked twice, not four times.
    #[tokio::test]
    async fn a_server_that_never_answers_is_asked_twice() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = AtomicU32::new(0);
        let result: Result<(), _> = with_retry(|| async {
            calls.fetch_add(1, Ordering::SeqCst);
            let request = reqwest::Client::new().get(&url);
            request.timeout(Duration::from_millis(100)).send().await?;
            Ok(())
        })
        .await;
        assert!(matches!(result, Err(FetchError::Http(e)) if e.is_timeout()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
