//! Parsers for `uv.lock` and `poetry.lock`.

use toml_edit::{ImDocument, Item, TableLike};

use crate::error::ParseError;
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile, python_name};

/// The source string for a package from the public index.
pub(crate) const PYPI_SOURCE: &str = "registry+https://pypi.org/simple";

fn text<'a>(table: &'a dyn TableLike, key: &str) -> Option<&'a str> {
    table.get(key)?.as_str()
}

/// Every `[[package]]` table.
fn packages(root: &toml_edit::Table) -> impl Iterator<Item = &toml_edit::Table> {
    root.get("package")
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flatten()
}

/// Parse `uv.lock`. Every editable or virtual package is a project.
///
/// # Errors
/// When it is not TOML, is a newer format, or an edge leads nowhere.
pub fn parse_uv_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let doc = ImDocument::parse(content.to_owned())?;
    let root = doc.as_table();
    let version = root.get("version").and_then(Item::as_integer);
    if version != Some(1) {
        return Err(ParseError::Structural(
            "uv.lock is not version 1, the only one this tool reads".to_owned(),
        ));
    }
    let mut locked = Vec::new();
    let mut dirs: Vec<Option<String>> = Vec::new();
    for package in packages(root) {
        let name = text(package, "name").ok_or_else(|| {
            ParseError::Structural("uv.lock: a [[package]] entry has no name".to_owned())
        })?;
        let (source, dir) = match package.get("source").and_then(Item::as_table_like) {
            None => (Some(PYPI_SOURCE.to_owned()), None),
            Some(source) => read_source(source),
        };
        locked.push(LockedPackage::new(
            python_name(name),
            text(package, "version").map(str::to_owned),
            source,
            Vec::new(),
        ));
        dirs.push(dir);
    }
    let mut edges: Vec<Vec<usize>> = Vec::new();
    for (i, package) in packages(root).enumerate() {
        let mut targets = Vec::new();
        for dep in dependency_lists(package) {
            let name = python_name(text(dep, "name").unwrap_or_default());
            let version = text(dep, "version");
            let source = dep
                .get("source")
                .and_then(Item::as_table_like)
                .and_then(|s| read_source(s).0);
            // uv states the version and source only where the name alone is ambiguous.
            let mut found = (0..locked.len())
                .filter(|&at| {
                    locked[at].name == name
                        && version.is_none_or(|v| locked[at].version.as_deref() == Some(v))
                        && (source.is_none() || locked[at].source == source)
                })
                .peekable();
            if found.peek().is_none() {
                return Err(ParseError::Structural(format!(
                    "uv.lock: `{}` needs `{name}`, which is not in it",
                    locked[i].name
                )));
            }
            targets.extend(found.filter(|to| !targets.contains(to)).collect::<Vec<_>>());
        }
        edges.push(targets);
    }
    let importers = dirs
        .into_iter()
        .enumerate()
        .filter_map(|(i, dir)| {
            Some(Importer {
                dir: Some(dir?),
                name: Some(locked[i].name.clone()),
                package: Some(i),
                dependencies: edges[i]
                    .iter()
                    .map(|&to| (locked[to].name.clone(), to))
                    .collect(),
            })
        })
        .collect();
    Ok(ResolvedLockfile::with_edges(locked, edges, importers).describe_edges())
}

/// The runtime, extra and group dependencies of a uv package.
fn dependency_lists(package: &toml_edit::Table) -> Vec<&dyn TableLike> {
    let nested = ["optional-dependencies", "dev-dependencies"]
        .iter()
        .filter_map(|key| package.get(key)?.as_table_like())
        .flat_map(|table| table.iter().map(|(_, list)| list));
    package
        .get("dependencies")
        .into_iter()
        .chain(nested)
        .filter_map(Item::as_array)
        .flatten()
        .filter_map(|dep| dep.as_inline_table().map(|t| t as &dyn TableLike))
        .collect()
}

/// A uv source as [`LockedPackage::source`] spells it, and the project directory when
/// the source is the project itself.
fn read_source(source: &dyn TableLike) -> (Option<String>, Option<String>) {
    for key in ["editable", "virtual", "directory"] {
        if let Some(dir) = text(source, key) {
            return (None, Some(if dir == "." { "" } else { dir }.to_owned()));
        }
    }
    let source = if let Some(url) = text(source, "registry") {
        index_source(url)
    } else if let Some(url) = text(source, "git") {
        format!("git+{url}")
    } else {
        let other = text(source, "url").or_else(|| text(source, "path"));
        other.unwrap_or("an unknown source").to_owned()
    };
    (Some(source), None)
}

/// A package index as [`LockedPackage::source`] spells it.
fn index_source(url: &str) -> String {
    let url = url.trim_end_matches('/');
    match url {
        "https://pypi.org/simple" => PYPI_SOURCE.to_owned(),
        url => format!("registry+{url}"),
    }
}

/// Parse `poetry.lock`. It records no project, so its directory's `pyproject.toml` is
/// taken to ask for whatever nothing else does.
///
/// # Errors
/// When it is not TOML, or is a format this does not read.
pub fn parse_poetry_lock(content: &str) -> Result<ResolvedLockfile, ParseError> {
    let doc = ImDocument::parse(content.to_owned())?;
    let root = doc.as_table();
    let version = root
        .get("metadata")
        .and_then(Item::as_table_like)
        .and_then(|m| text(m, "lock-version"));
    if !version.is_some_and(|v| matches!(v.split('.').next(), Some("1" | "2"))) {
        return Err(ParseError::Structural(format!(
            "poetry.lock version {} is not one this tool reads (1 and 2)",
            version.unwrap_or("missing")
        )));
    }
    let mut locked = Vec::new();
    for package in packages(root) {
        let (Some(name), Some(version)) = (text(package, "name"), text(package, "version")) else {
            return Err(ParseError::Structural(
                "poetry.lock: a [[package]] entry has no name or no version".to_owned(),
            ));
        };
        let source = match package.get("source").and_then(Item::as_table_like) {
            None => PYPI_SOURCE.to_owned(),
            Some(source) => {
                let url = text(source, "url").unwrap_or("an unknown source");
                match text(source, "type") {
                    Some("legacy") => index_source(url),
                    Some("git") => format!("git+{url}"),
                    _ => url.to_owned(),
                }
            }
        };
        locked.push(LockedPackage::new(
            python_name(name),
            Some(version.to_owned()),
            Some(source),
            Vec::new(),
        ));
    }
    let mut edges: Vec<Vec<usize>> = packages(root)
        .map(|package| {
            let names: Vec<String> = package
                .get("dependencies")
                .and_then(Item::as_table_like)
                .into_iter()
                .flat_map(|deps| deps.iter().map(|(name, _)| python_name(name)))
                .collect();
            // An extra nobody asked for is listed here and locked nowhere.
            (0..locked.len())
                .filter(|&to| names.contains(&locked[to].name))
                .collect()
        })
        .collect();
    let asked_for: Vec<usize> = (0..locked.len())
        .filter(|to| !edges.iter().any(|targets| targets.contains(to)))
        .collect();
    let importer = Importer {
        dir: Some(String::new()),
        name: None,
        package: Some(locked.len()),
        dependencies: locked
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name.clone(), i))
            .collect(),
    };
    locked.push(LockedPackage::new(String::new(), None, None, Vec::new()));
    edges.push(asked_for);
    Ok(ResolvedLockfile::with_edges(locked, edges, vec![importer]).describe_edges())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uv_projects_resolve_to_their_own_versions() {
        let lock = parse_uv_lock(
            r#"version = 1
revision = 3
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "Flask" }, { name = "numpy", version = "2.0.0", marker = "x" }]
[package.dev-dependencies]
dev = [{ name = "numpy", version = "1.0.0" }]
[[package]]
name = "lib"
source = { editable = "libs/lib" }
[[package]]
name = "flask"
version = "3.0.0"
source = { registry = "https://pypi.org/simple/" }
[[package]]
name = "numpy"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "numpy"
version = "2.0.0"
source = { registry = "https://download.example/whl" }
[[package]]
name = "forked"
version = "1.0.0"
source = { git = "https://example.invalid/f?rev=a#a" }
"#,
        )
        .unwrap();
        let app = lock.importer("", None).unwrap();
        let found: Vec<String> = app
            .dependencies
            .iter()
            .map(|(_, i)| lock.packages[*i].label())
            .collect();
        assert_eq!(found, ["flask 3.0.0", "numpy 2.0.0", "numpy 1.0.0"]);
        assert!(lock.importer("libs/lib", None).is_some());
        assert_eq!(lock.packages[2].source.as_deref(), Some(PYPI_SOURCE));
        assert_eq!(
            lock.packages[4].source.as_deref(),
            Some("registry+https://download.example/whl")
        );
        assert!(
            lock.packages[5]
                .source
                .as_deref()
                .unwrap()
                .starts_with("git+")
        );
    }

    #[test]
    fn poetry_packages_are_read_with_their_edges() {
        let lock = parse_poetry_lock(
            r#"[[package]]
name = "Requests"
version = "2.0.0"
[package.dependencies]
urllib3 = ">=1"
PySocks = { version = ">=1", optional = true }
[[package]]
name = "urllib3"
version = "1.26.0"
[[package]]
name = "corp"
version = "1.0.0"
[package.source]
type = "legacy"
url = "https://pypi.corp.example/simple"
[metadata]
lock-version = "2.1"
"#,
        )
        .unwrap();
        let chains = lock.chains();
        assert_eq!(chains.to(&lock, 1), ["(root)", "requests 2.0.0"]);
        assert_eq!(
            lock.packages[2].source.as_deref(),
            Some("registry+https://pypi.corp.example/simple")
        );
    }

    #[test]
    fn an_unknown_version_is_an_error() {
        assert!(parse_uv_lock("version = 2\n").is_err());
        assert!(parse_uv_lock("").is_err());
        assert!(parse_poetry_lock("[metadata]\nlock-version = \"3.0\"\n").is_err());
        assert!(parse_poetry_lock("").is_err());
    }
}
