//! One of several places a fetcher asks for a package, in order.

use std::fmt;

use crate::check::authority_of;

/// One of the repositories a fetcher asks in order. See
/// [`RegistryFetcher::repositories`](super::RegistryFetcher::repositories).
#[derive(Clone, PartialEq, Eq)]
pub struct Repository {
    root: String,
    public: bool,
}

impl Repository {
    /// The repository at `root`. It is `public` when advisories published under a package's
    /// name describe what this repository serves, and the name is no secret.
    #[must_use]
    pub fn new(root: impl Into<String>, public: bool) -> Self {
        Self {
            root: root.into(),
            public,
        }
    }

    /// The address as configured. It may carry credentials, so never print it: see
    /// [`host`](Self::host).
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Whether advisories describe what this repository serves.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.public
    }

    /// The host and port, for messages. Holds no credentials.
    #[must_use]
    pub fn host(&self) -> String {
        authority_of(&self.root).unwrap_or_else(|| "a private repository".to_owned())
    }
}

/// Without the address, which may carry credentials.
impl fmt::Debug for Repository {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Repository")
            .field("host", &self.host())
            .field("public", &self.public)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Repository;

    #[test]
    fn credentials_are_not_printed() {
        let repository =
            Repository::new("https://ci:hunter2@nexus.example:8443/m?t=hunter2", false);
        assert_eq!(repository.host(), "nexus.example:8443");
        assert!(!format!("{repository:?}").contains("hunter2"));
        // Too ambiguous to split into credentials and host, so nothing of it is shown.
        let unclear = Repository::new("https://ci:hun/ter2@nexus.example/m", false);
        assert_eq!(unclear.host(), "a private repository");
    }
}
