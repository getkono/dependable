//! Parsers for `uv.lock` and `poetry.lock`.

use toml_edit::{ImDocument, Item, Table, TableLike};

use crate::error::ParseError;
use crate::lockfiles::resolved::{Importer, LockedPackage, ResolvedLockfile, python_name};

/// The source string for a package from the public index.
pub(crate) const PYPI_SOURCE: &str = "registry+https://pypi.org/simple";

fn text<'a>(table: &'a dyn TableLike, key: &str) -> Option<&'a str> {
    table.get(key)?.as_str()
}

/// Every `[[package]]` table of a TOML lockfile. Poetry writes `package = []` for none.
///
/// # Errors
/// When `package` is anything else.
pub(super) fn packages(root: &Table) -> Result<Vec<&Table>, ParseError> {
    match root.get("package") {
        None => Ok(Vec::new()),
        Some(Item::ArrayOfTables(list)) => Ok(list.iter().collect()),
        Some(item) if item.as_array().is_some_and(toml_edit::Array::is_empty) => Ok(Vec::new()),
        Some(_) => Err(not("package", "a list of packages")),
    }
}

fn not(key: &str, what: &str) -> ParseError {
    ParseError::Structural(format!("`{key}` is not {what}"))
}

/// The table at `key`, if there is one.
fn table<'a>(package: &'a Table, key: &str) -> Result<Option<&'a dyn TableLike>, ParseError> {
    package
        .get(key)
        .map(|item| item.as_table_like().ok_or_else(|| not(key, "a table")))
        .transpose()
}

/// Parse `uv.lock`. Every editable or virtual package is a project.
///
/// # Errors
/// When it is not TOML, is a newer format, a list in it is not one, or an edge leads nowhere.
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
    let listed = packages(root)?;
    for &package in &listed {
        let name = text(package, "name").ok_or_else(|| {
            ParseError::Structural("uv.lock: a [[package]] entry has no name".to_owned())
        })?;
        let (source, dir) = match table(package, "source")? {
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
    for (i, package) in listed.iter().enumerate() {
        let mut targets = Vec::new();
        for dep in dependency_lists(package)? {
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
fn dependency_lists(package: &Table) -> Result<Vec<&dyn TableLike>, ParseError> {
    let mut lists: Vec<&Item> = package.get("dependencies").into_iter().collect();
    for key in ["optional-dependencies", "dev-dependencies"] {
        lists.extend(
            table(package, key)?
                .into_iter()
                .flat_map(|table| table.iter().map(|(_, list)| list)),
        );
    }
    let mut dependencies = Vec::new();
    for list in lists {
        let malformed = || not("dependencies", "a list of dependencies");
        for dep in list.as_array().ok_or_else(malformed)? {
            let dep = dep.as_inline_table().ok_or_else(malformed)?;
            dependencies.push(dep as &dyn TableLike);
        }
    }
    Ok(dependencies)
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
/// When it is not TOML, is a format this does not read, or a list in it is not one.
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
    let listed = packages(root)?;
    for &package in &listed {
        let (Some(name), Some(version)) = (text(package, "name"), text(package, "version")) else {
            return Err(ParseError::Structural(
                "poetry.lock: a [[package]] entry has no name or no version".to_owned(),
            ));
        };
        let source = match table(package, "source")? {
            None => PYPI_SOURCE.to_owned(),
            Some(source) => {
                let url = text(source, "url").unwrap_or("an unknown source");
                match text(source, "type") {
                    Some("legacy") => index_source(url),
                    Some("git") => format!("git+{url}"),
                    // Unlike `file`, which is an archive someone built.
                    Some("directory") => format!("file:{url}"),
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
    let mut edges: Vec<Vec<usize>> = listed
        .iter()
        .map(|package| {
            let names: Vec<String> = table(package, "dependencies")?
                .into_iter()
                .flat_map(|deps| deps.iter().map(|(name, _)| python_name(name)))
                .collect();
            // An extra nobody asked for is listed here and locked nowhere.
            Ok((0..locked.len())
                .filter(|&to| names.contains(&locked[to].name))
                .collect())
        })
        .collect::<Result<_, ParseError>>()?;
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
    fn a_list_that_is_not_one_is_an_error() {
        let named = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n";
        for body in [
            "package = \"a\"\n".to_owned(),
            "package = [\"a\"]\n".to_owned(),
            "[package]\nname = \"a\"\n".to_owned(),
            format!("{named}source = \"https://pypi.corp.example/simple\"\n"),
            format!("{named}dependencies = \"b\"\n"),
        ] {
            let uv = format!("version = 1\n{body}");
            assert!(parse_uv_lock(&uv).is_err(), "{uv}");
            let poetry = format!("{body}[metadata]\nlock-version = \"2.1\"\n");
            assert!(parse_poetry_lock(&poetry).is_err(), "{poetry}");
        }
        assert!(parse_uv_lock(&format!("version = 1\n{named}dependencies = [\"b\"]\n")).is_err());
        assert!(parse_uv_lock("version = 1\n").is_ok());
        assert!(parse_poetry_lock("package = []\n[metadata]\nlock-version = \"2.1\"\n").is_ok());
    }

    #[test]
    fn an_unknown_version_is_an_error() {
        assert!(parse_uv_lock("version = 2\n").is_err());
        assert!(parse_uv_lock("").is_err());
        assert!(parse_poetry_lock("[metadata]\nlock-version = \"3.0\"\n").is_err());
        assert!(parse_poetry_lock("").is_err());
    }
}
