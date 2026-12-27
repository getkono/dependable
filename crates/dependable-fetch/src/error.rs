//! Error type for the fetch layer.

use std::time::Duration;

use thiserror::Error;

use crate::registries::Repository;

/// An error from a registry or OSV request.
///
/// `#[non_exhaustive]`: match with a wildcard arm so new variants are additive.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FetchError {
    /// A request that failed in transport: a timeout, a refused connection, a TLS or
    /// redirect failure.
    ///
    /// Built through the `From<reqwest::Error>` impl, which drops the request URL.
    /// reqwest's `Display` ends with ` for url (...)`, and a registry root can carry a
    /// credential in its path or query, or in userinfo on any request not built
    /// through a `RequestBuilder`; left in, it would reach the table output and the
    /// GitHub annotations verbatim. The ecosystem and package name are reported beside
    /// the error, so the URL adds nothing the reader lacks.
    #[error("http error: {0}")]
    Http(reqwest::Error),

    /// The registry answered that the named package does not exist.
    #[error("package `{0}` not found")]
    NotFound(String),

    /// The registry answered a package request with an unsuccessful HTTP status that
    /// does not mean "not found".
    #[error("registry returned status {code} for `{package}`")]
    Status {
        /// The HTTP status code.
        code: u16,
        /// The package that was requested.
        package: String,
        /// How long the registry asked to be left alone, from `Retry-After`.
        retry_after: Option<Duration>,
    },

    /// A successful response that carried no versions at all.
    ///
    /// Distinct from [`NotFound`](Self::NotFound), which is the registry saying the
    /// package does not exist. A `200` with an empty version list is not that answer: a
    /// Nexus or Artifactory group repository whose upstream proxy is down serves exactly
    /// such a locally-merged document for a package that certainly does exist. Treating
    /// it as a 404 exempted it from a `--fail-on` gate, certifying a build against a
    /// dependency nothing was ever known about.
    #[error("registry listed no versions for `{package}`")]
    EmptyVersionList {
        /// The package that was requested.
        package: String,
    },

    /// A successful registry response whose body arrived whole and is not the expected
    /// document, or is too long to be one. A body that broke off is
    /// [`Http`](Self::Http).
    #[error("failed to decode response for `{package}`: {detail}")]
    Decode {
        /// The package that was requested.
        package: String,
        /// Why the body could not be decoded.
        detail: String,
    },

    /// One of several repositories asked in order did not answer, so none after it was asked.
    #[error("{}: {error}", repository.host())]
    Repository {
        /// The one that did not answer.
        repository: Repository,
        /// What happened.
        error: Box<FetchError>,
    },

    /// An OSV response that could not be used: a body that failed to decode, or a
    /// `querybatch` answer with fewer results than queries. The string says which.
    #[error("OSV query failed: {0}")]
    Osv(String),

    /// OSV answered with an unsuccessful HTTP status.
    #[error("OSV returned status {code}")]
    OsvStatus {
        /// The HTTP status code.
        code: u16,
        /// How long OSV asked to be left alone, from `Retry-After`.
        retry_after: Option<Duration>,
    },
}

impl From<reqwest::Error> for FetchError {
    /// Wraps a transport error with its URL removed, so no credential embedded in a
    /// registry root survives into the message. See [`FetchError::Http`].
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error.without_url())
    }
}

impl FetchError {
    /// Whether the registry answered, permanently, that this package has nothing to
    /// offer: it does not exist, or every release of it is yanked.
    ///
    /// Such an answer is a per-dependency fact rather than a registry that could not be
    /// reached, so it neither marks the registry unreachable nor fails a gate.
    #[must_use]
    pub fn is_permanent_absence(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    /// Whether retrying might succeed.
    ///
    /// Rate limits and server faults are the registry saying "not now"; a timeout or a
    /// refused connection is the network doing the same. A 404 is an answer, and a
    /// decode failure is a response we will parse identically next time — retrying
    /// either only spends the user's time reaching the same conclusion.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Status { code, .. } | Self::OsvStatus { code, .. } => {
                *code == 429 || (500..600).contains(code)
            }
            // Every request here only reads, so one that broke off can be repeated. A
            // request that could not be built, or redirects in circles, cannot improve.
            Self::Http(error) => !error.is_builder() && !error.is_redirect(),
            Self::Repository { error, .. } => error.is_transient(),
            // An empty-but-well-formed document parses the same way next time, so a
            // retry only spends the user's time reaching the same conclusion — the same
            // reasoning as a decode failure. It is still not a 404, so the gate refuses
            // to certify through it.
            Self::NotFound(_)
            | Self::EmptyVersionList { .. }
            | Self::Decode { .. }
            | Self::Osv(_) => false,
        }
    }

    /// How long the server asked to be left alone, whichever repository it was.
    pub(crate) fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Status { retry_after, .. } | Self::OsvStatus { retry_after, .. } => *retry_after,
            Self::Repository { error, .. } => error.retry_after(),
            _ => None,
        }
    }

    /// The transport error behind this, whichever repository it came from.
    pub(crate) fn transport(&self) -> Option<&reqwest::Error> {
        match self {
            Self::Http(error) => Some(error),
            Self::Repository { error, .. } => error.transport(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FetchError;

    /// A loopback URL on a port nothing listens on, so a request to it fails with a
    /// refused connection and no external network is involved.
    fn closed_loopback_root() -> String {
        // Bind then drop a listener so the port is free and closed.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("bind loopback")
            .port();
        format!("127.0.0.1:{port}")
    }

    /// Converts `raw`, after checking that reqwest's own message carries `secret` (so
    /// the test proves the conversion is what removes it), and checks the result.
    fn assert_redacted(raw: reqwest::Error, secret: &str) {
        assert!(raw.to_string().contains(secret), "{raw}");

        let error = FetchError::from(raw);
        let display = error.to_string();
        assert!(!display.contains(secret), "{display}");
        assert!(!format!("{error:?}").contains(secret), "{error:?}");
        assert!(display.starts_with("http error: "), "{display}");
        // The URL goes; the kind of failure stays, so retry still applies.
        assert!(error.is_transient());
    }

    /// A refused connection to a root carrying `user:secret@` does not print the
    /// credential.
    #[tokio::test]
    async fn http_error_display_omits_url_userinfo() {
        let url = format!(
            "http://user:secret@{}/index/se/rd/serde",
            closed_loopback_root()
        );
        // `Client::execute` keeps the userinfo in the URL it reports; the
        // `RequestBuilder` path moves it into a basic-auth header first, so this is
        // the route on which reqwest itself would print it.
        let request = reqwest::Request::new(reqwest::Method::GET, url.parse().expect("valid url"));
        let raw = reqwest::Client::new()
            .execute(request)
            .await
            .expect_err("nothing listens on a closed port");

        assert_redacted(raw, "secret");
    }

    /// A token carried in the path, which reqwest never strips, is not printed either.
    #[tokio::test]
    async fn http_error_display_omits_path_token() {
        let url = format!(
            "http://{}/tok-s3cr3t/npm/serde?auth=q-s3cr3t",
            closed_loopback_root()
        );
        let raw = reqwest::Client::new()
            .get(&url)
            .send()
            .await
            .expect_err("nothing listens on a closed port");

        assert_redacted(raw, "s3cr3t");
    }
}
