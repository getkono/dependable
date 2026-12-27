//! Parser for Python `pyproject.toml` (and pixi's `pixi.toml`).
//!
//! Reads the standard tables (`[project]`, `[dependency-groups]`, `[build-system]`) and
//! those of Poetry, uv, PDM, Rye, Hatch and pixi. A dependency that does not come from PyPI is
//! kept, marked with where the project's settings say it comes from.

use std::collections::HashMap;
use std::ops::Range;

use regex::Regex;
use toml_edit::{Array, ImDocument, Item as TomlItem, TableLike};

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use super::requirements_txt::{editable, parse_pep508_spec, private_index};
use crate::coverage::{Gap, GapKind};
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::lockfiles::python_name;
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `pyproject.toml` / `pixi.toml`.
pub struct PyprojectTomlParser;

impl Parser for PyprojectTomlParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        // A blank keeps every offset where it was.
        let content = content.replacen(
            '\u{feff}',
            "   ",
            usize::from(content.starts_with('\u{feff}')),
        );
        let doc = ImDocument::parse(content.as_str())?;
        let root = doc.as_table();
        let mut read = Read {
            starts: line_starts(&content),
            items: Vec::new(),
        };
        let mut parsed = ParsedManifest::new(ManifestKind::PyprojectToml, Vec::new());

        read.standard(root)?;
        read.uv(root)?;
        read.poetry(root)?;
        let conda = read.pixi(root)?;
        if conda > 0 {
            parsed.gaps.push(Gap::new(
                GapKind::PartialTree,
                "",
                format!("names {conda} conda packages, which no advisory source here covers"),
            ));
        }
        for (_, group) in groups(root, &["tool", "pdm", "dev-dependencies"])? {
            read.array(group, DependencyKind::Dev)?;
        }
        if let Some(list) = nav(root, &["tool", "rye", "dev-dependencies"]) {
            read.array(list, DependencyKind::Dev)?;
        }
        read.sources(root, &["tool", "pdm", "source"], "pypi")?;
        read.sources(root, &["tool", "rye", "sources"], "default")?;
        // Hatch installs these with pip, which reads no setting here.
        for (_, environment) in entries(root, &["tool", "hatch", "envs"]) {
            for table in ["dependencies", "extra-dependencies"] {
                if let Some(list) = environment.as_table_like().and_then(|e| e.get(table)) {
                    read.array(list, DependencyKind::Dev)?;
                }
            }
        }

        parsed.items = read.items;
        parsed.requires_python = ["project.requires-python", "tool.poetry.dependencies.python"]
            .iter()
            .find_map(|path| {
                let path: Vec<&str> = path.split('.').collect();
                Some(nav(root, &path)?.as_str()?.to_owned())
            });
        dynamic(root, &mut parsed);
        Ok(parsed)
    }
}

/// Record a dependency list `[project]` leaves to the build backend to supply.
fn dynamic(root: &dyn TableLike, parsed: &mut ParsedManifest) {
    let Some(fields) = nav(root, &["project", "dynamic"]).and_then(TomlItem::as_array) else {
        return;
    };
    let lists = |name: &str| fields.iter().any(|field| field.as_str() == Some(name));
    let mut unread = false;
    // Poetry reads its own table, which is read here too.
    if lists("dependencies") && nav(root, &["tool", "poetry", "dependencies"]).is_none() {
        let files = nav(root, &["tool", "setuptools", "dynamic", "dependencies"]);
        unread |= !requirement_files(files, parsed);
    }
    if lists("optional-dependencies") && nav(root, &["tool", "poetry", "extras"]).is_none() {
        let extras: Vec<_> = entries(
            root,
            &["tool", "setuptools", "dynamic", "optional-dependencies"],
        )
        .collect();
        unread |= extras.is_empty();
        for (_, files) in extras {
            unread |= !requirement_files(Some(files), parsed);
        }
    }
    if unread {
        parsed.gaps.push(Gap::new(
            GapKind::PartialTree,
            "",
            "leaves its dependencies to a build step, which this tool does not run; a lockfile \
             would list them",
        ));
    }
}

/// Add setuptools' `{ file = … }` to the files `parsed` includes. False when it is not one.
fn requirement_files(item: Option<&TomlItem>, parsed: &mut ParsedManifest) -> bool {
    let Some(file) = item
        .and_then(TomlItem::as_table_like)
        .and_then(|table| table.get("file"))
    else {
        return false;
    };
    match (file.as_str(), file.as_array()) {
        (Some(file), _) => parsed.includes.push(file.to_owned()),
        (_, Some(files)) => parsed
            .includes
            .extend(files.iter().filter_map(|f| f.as_str()).map(str::to_owned)),
        _ => return false,
    }
    true
}

struct Read {
    starts: Vec<usize>,
    items: Vec<Item>,
}

impl Read {
    /// PEP 621, 735 and 518.
    fn standard(&mut self, root: &dyn TableLike) -> Result<(), ParseError> {
        let list = |path: &[&str]| nav(root, path);
        if let Some(list) = list(&["project", "dependencies"]) {
            self.array(list, DependencyKind::Normal)?;
        }
        // An extra is installed only when the consumer asks for it.
        for (_, extra) in groups(root, &["project", "optional-dependencies"])? {
            self.array(extra, DependencyKind::Optional)?;
        }
        // Groups are for development, and never part of an install.
        for (_, group) in groups(root, &["dependency-groups"])? {
            self.array(group, DependencyKind::Dev)?;
        }
        // Real packages, resolved and installed to build with.
        if let Some(list) = list(&["build-system", "requires"]) {
            self.array(list, DependencyKind::Build)?;
        }
        Ok(())
    }

    fn uv(&mut self, root: &dyn TableLike) -> Result<(), ParseError> {
        let Some(uv) = nav(root, &["tool", "uv"]).and_then(TomlItem::as_table_like) else {
            return Ok(());
        };
        for (list, kind) in [
            ("dev-dependencies", DependencyKind::Dev),
            ("override-dependencies", DependencyKind::Override),
            // These only limit what something else asks for.
            ("constraint-dependencies", DependencyKind::Workspace),
            ("build-constraint-dependencies", DependencyKind::Workspace),
        ] {
            if let Some(list) = uv.get(list) {
                self.array(list, kind)?;
            }
        }
        let indexes = named_urls(uv.get("index"));
        let default = tables(uv.get("index"))
            .find(|index| index.get("default").and_then(TomlItem::as_bool) == Some(true))
            .and_then(|index| index.get("url"))
            .or_else(|| uv.get("index-url"))
            .and_then(TomlItem::as_str)
            .and_then(private_index);
        let sources = uv.get("sources").and_then(TomlItem::as_table_like);
        for item in &mut self.items {
            if item.source != PackageSource::Registry {
                continue;
            }
            let source = sources.and_then(|sources| {
                let named =
                    |(name, _): &(&str, &TomlItem)| python_name(name) == python_name(&item.name);
                sources.iter().find(named).map(|(_, source)| source)
            });
            // With a marker per source, any one of them may be what is installed.
            let source = source.and_then(|s| {
                s.as_table_like().or_else(|| {
                    let first = s.as_array()?.iter().next()?;
                    first.as_inline_table().map(|t| t as &dyn TableLike)
                })
            });
            match source {
                Some(source) => locate(item, source, "index", &indexes),
                None => item.registry.clone_from(&default),
            }
        }
        Ok(())
    }

    fn poetry(&mut self, root: &dyn TableLike) -> Result<(), ParseError> {
        let before = self.items.len();
        self.table(
            nav(root, &["tool", "poetry", "dependencies"]),
            DependencyKind::Normal,
        )?;
        // Any group is a development grouping (`dev`, `test`, `docs`).
        for (_, group) in entries(root, &["tool", "poetry", "group"]) {
            let list = group.as_table_like().and_then(|g| g.get("dependencies"));
            self.table(list, DependencyKind::Dev)?;
        }
        self.table(
            nav(root, &["tool", "poetry", "dev-dependencies"]),
            DependencyKind::Dev,
        )?;
        // Poetry 2 lists dependencies in `[project]` and adds settings here. An entry with
        // no version only says more about the one there.
        let (declared, added) = self.items.split_at_mut(before);
        let mut keep = vec![true; before];
        for item in added {
            let twin = declared.iter_mut().find(|d| {
                item.version_constraint.is_empty()
                    && python_name(&d.name) == python_name(&item.name)
            });
            keep.push(twin.is_none());
            if let Some(twin) = twin {
                twin.source = item.source;
                twin.registry = item.registry.take();
            }
        }
        let mut keep = keep.into_iter();
        self.items.retain(|_| keep.next().unwrap_or(true));

        let sources = nav(root, &["tool", "poetry", "source"]);
        if sources.is_none() {
            return Ok(());
        }
        let urls = named_urls(sources);
        // A primary source takes PyPI's place unless PyPI is named among them.
        let pypi = tables(sources).any(|source| {
            source
                .get("name")
                .and_then(TomlItem::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case("pypi"))
        });
        let default = tables(sources)
            .filter(|_| !pypi)
            .find(|source| {
                let priority = source.get("priority").and_then(TomlItem::as_str);
                let flag = |name| source.get(name).and_then(TomlItem::as_bool) == Some(true);
                matches!(priority, None | Some("primary" | "default")) && !flag("secondary")
            })
            .and_then(|source| private_index(source.get("url")?.as_str()?));
        for item in &mut self.items {
            item.registry = match item.registry.take() {
                Some(name) => match urls.get(name.as_str()) {
                    Some(url) => url.clone(),
                    None => Some(name),
                },
                None => default.clone(),
            };
        }
        Ok(())
    }

    /// PDM's and Rye's list of indexes at `path`. Every one is asked for every package, and
    /// PyPI beside them unless one is named `public` in its place, so with a private one a
    /// package may come from there. PDM's `include_packages` and `exclude_packages` narrow
    /// that down.
    fn sources(
        &mut self,
        root: &dyn TableLike,
        path: &[&str],
        public: &str,
    ) -> Result<(), ParseError> {
        let list = nav(root, path);
        let written = match list {
            None => return Ok(()),
            Some(TomlItem::ArrayOfTables(list)) => list.len(),
            Some(list) => list
                .as_array()
                .ok_or_else(|| not_a_list(&path.join(".")))?
                .len(),
        };
        let sources: Vec<IndexSource> = tables(list)
            .map(|table| IndexSource::read(table, public))
            .collect::<Result<_, _>>()?;
        if sources.len() != written {
            return Err(not_a_list(&path.join(".")));
        }
        for item in &mut self.items {
            if item.source != PackageSource::Registry || item.registry.is_some() {
                continue;
            }
            let name = python_name(&item.name);
            let listed = |patterns: &[Regex]| patterns.iter().any(|p| p.is_match(&name));
            let only: Vec<_> = sources.iter().filter(|s| listed(&s.include)).collect();
            let asked = if only.is_empty() {
                let rest = sources.iter().filter(|s| !listed(&s.exclude));
                rest.collect()
            } else {
                only
            };
            item.registry = asked.into_iter().find_map(|s| s.private.clone());
        }
        Ok(())
    }

    /// pixi's tables, returning how many conda packages they name. Those come from a conda
    /// channel, so asking PyPI about the same name would answer for something else.
    fn pixi(&mut self, root: &dyn TableLike) -> Result<usize, ParseError> {
        let mut scopes: Vec<&dyn TableLike> = Vec::new();
        // A `pixi.toml` is the same table at the top level.
        let top = match nav(root, &["tool", "pixi"]).and_then(TomlItem::as_table_like) {
            Some(pixi) => pixi,
            None if root.contains_key("workspace") || root.contains_key("pypi-dependencies") => {
                root
            }
            None if root.contains_key("project") && !root.contains_key("build-system") => root,
            None => return Ok(0),
        };
        scopes.push(top);
        for (_, feature) in entries(top, &["feature"]) {
            scopes.extend(feature.as_table_like());
        }
        let targets: Vec<&dyn TableLike> = scopes
            .iter()
            .flat_map(|scope| entries(*scope, &["target"]))
            .filter_map(|(_, target)| target.as_table_like())
            .collect();
        scopes.extend(targets);
        let mut conda = 0;
        for scope in scopes {
            self.table(scope.get("pypi-dependencies"), DependencyKind::Normal)?;
            for table in ["dependencies", "host-dependencies", "build-dependencies"] {
                let table = scope.get(table).and_then(TomlItem::as_table_like);
                conda += table.map_or(0, |table| {
                    table.iter().filter(|(name, _)| *name != "python").count()
                });
            }
        }
        Ok(conda)
    }

    /// A `name = "constraint"` table, as Poetry and pixi write them.
    fn table(&mut self, table: Option<&TomlItem>, kind: DependencyKind) -> Result<(), ParseError> {
        let Some(table) = table else {
            return Ok(());
        };
        let table = table
            .as_table_like()
            .ok_or_else(|| ParseError::Structural("a dependency table is not one".to_owned()))?;
        for (name, value) in table.iter() {
            if name == "python" {
                continue;
            }
            // One entry per marker: any of them may be what is installed.
            if let Some(list) = value.as_array() {
                let first = self.items.len();
                for entry in list.iter() {
                    match entry.as_inline_table() {
                        Some(entry) => self.described(name, entry, kind),
                        None => return Err(not_a_dependency(name)),
                    }
                }
                // Rewriting one branch would undo the split.
                if self.items.len() - first > 1 {
                    for item in &mut self.items[first..] {
                        item.version_col_end = item.version_col_start;
                    }
                }
            } else if let (Some(version), Some(span)) = (value.as_str(), value.span()) {
                let item = self.versioned(name, version, &span, kind);
                self.items.push(item);
            } else if let Some(entry) = value.as_table_like() {
                self.described(name, entry, kind);
            } else {
                return Err(not_a_dependency(name));
            }
        }
        Ok(())
    }

    /// A `{ version = …, source = …, git = … }` entry.
    fn described(&mut self, name: &str, entry: &dyn TableLike, kind: DependencyKind) {
        let version = entry
            .get("version")
            .and_then(|v| Some((v.as_str()?, v.span()?)));
        let mut item = match version {
            Some((version, span)) => self.versioned(name, version, &span, kind),
            None => Item {
                kind,
                ..Item::locked(name, None)
            },
        };
        item.source = PackageSource::Registry;
        locate(&mut item, entry, "source", &HashMap::new());
        self.items.push(item);
    }

    /// An array of PEP 508 requirements.
    fn array(&mut self, list: &TomlItem, kind: DependencyKind) -> Result<(), ParseError> {
        let list = list
            .as_array()
            .ok_or_else(|| not_a_list(list.to_string().trim()))?;
        self.requirements(list, kind)
    }

    fn requirements(&mut self, list: &Array, kind: DependencyKind) -> Result<(), ParseError> {
        for value in list.iter() {
            // `{ include-group = … }` names a group that is read on its own.
            if value.is_inline_table() {
                continue;
            }
            let spec = value
                .as_str()
                .ok_or_else(|| not_a_dependency(value.to_string().trim()))?;
            // PDM's `-e ./sub` is a path in this project, and only a URL is not.
            let option = ["--editable", "-e"]
                .iter()
                .find_map(|o| spec.strip_prefix(o));
            if let Some(target) = option {
                let target = target.trim_start_matches([' ', '=']).trim_end();
                self.items
                    .extend(editable(target).map(|item| Item { kind, ..item }));
                continue;
            }
            let Some(found) = parse_pep508_spec(spec) else {
                return Err(not_a_dependency(spec));
            };
            let span = value.span().unwrap_or_default();
            let (line, column) = offset_to_line_col(&self.starts, span.start + 1);
            // An escape makes the text longer than what it says.
            let exact = span.len() == spec.len() + 2;
            self.items.push(found.item(line, column, exact, kind));
        }
        Ok(())
    }

    /// An item for a quoted version at `span`.
    fn versioned(
        &self,
        name: &str,
        version: &str,
        span: &Range<usize>,
        kind: DependencyKind,
    ) -> Item {
        let (line, start) = offset_to_line_col(&self.starts, span.start + 1);
        let mut item = Item::locked(name, None);
        item.version_constraint = version.to_owned();
        item.source = PackageSource::Registry;
        item.version_line = line;
        item.version_col_start = start;
        item.version_col_end = start + span.len().saturating_sub(2);
        item.kind = kind;
        item
    }
}

/// One index of PDM's or Rye's.
struct IndexSource {
    /// Its host, when it is not PyPI.
    private: Option<String>,
    /// The packages that come from here and nowhere else.
    include: Vec<Regex>,
    /// The packages that do not come from here.
    exclude: Vec<Regex>,
}

impl IndexSource {
    fn read(table: &dyn TableLike, public: &str) -> Result<Self, ParseError> {
        let text = |key| table.get(key).and_then(TomlItem::as_str);
        let name = text("name").unwrap_or("an unnamed index");
        let private = match text("url") {
            Some(url) => private_index(url).map(|host| match host.as_str() {
                "" => "a local directory".to_owned(),
                _ => host,
            }),
            // Settings for the default index, or one whose address is in the user's own.
            None => (name != public).then(|| name.to_owned()),
        };
        let patterns = |key: &str| -> Result<Vec<Regex>, ParseError> {
            let Some(list) = table.get(key) else {
                return Ok(Vec::new());
            };
            let list = list.as_array().ok_or_else(|| not_a_list(key))?;
            list.iter()
                .map(|pattern| pattern.as_str().and_then(glob))
                .collect::<Option<_>>()
                .ok_or_else(|| not_a_list(key))
        };
        Ok(Self {
            private,
            include: patterns("include_packages")?,
            exclude: patterns("exclude_packages")?,
        })
    }
}

/// A shell pattern for a package name, as Python's `fnmatch` reads it.
fn glob(pattern: &str) -> Option<Regex> {
    let mut regex = String::from("^");
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            '[' if rest.contains(']') => {
                let (set, after) = rest.split_once(']')?;
                let (not, set) = match set.strip_prefix('!') {
                    Some(set) => ("^", set),
                    None => ("", set),
                };
                regex.push_str(&format!(
                    "[{not}{}]",
                    set.replace('\\', "").replace('[', "")
                ));
                rest = after;
            }
            // Compared with a normalized name.
            '_' | '.' => regex.push('-'),
            c => regex.push_str(&regex::escape(&c.to_lowercase().to_string())),
        }
    }
    regex.push('$');
    Regex::new(&regex).ok()
}

fn not_a_list(name: &str) -> ParseError {
    ParseError::Structural(format!("`{name}` is not a list this tool can read"))
}

fn not_a_dependency(text: &str) -> ParseError {
    ParseError::Structural(format!("`{text}` is not a dependency this tool can read"))
}

/// Mark `item` with where a table says its code comes from. `index` is the key that names
/// one of `indexes`; without any, the name itself is kept for the caller to look up.
fn locate(
    item: &mut Item,
    source: &dyn TableLike,
    index: &str,
    indexes: &HashMap<String, Option<String>>,
) {
    let has = |keys: &[&str]| keys.iter().any(|key| source.contains_key(key));
    if has(&["path", "workspace", "file"]) {
        item.source = PackageSource::Local;
    } else if has(&["git", "hg", "svn"]) {
        item.source = PackageSource::Git;
    } else if has(&["url"]) {
        item.source = PackageSource::Unidentified;
    } else if let Some(name) = source.get(index).and_then(TomlItem::as_str) {
        item.registry = match indexes.get(name) {
            Some(url) => url.clone(),
            None => Some(name.to_owned()),
        };
    }
}

/// `name` to its private URL, or to `None` when it is PyPI, of a list of indexes.
fn named_urls(list: Option<&TomlItem>) -> HashMap<String, Option<String>> {
    let mut urls: HashMap<_, _> = tables(list)
        .filter_map(|index| {
            let text = |key| index.get(key).and_then(TomlItem::as_str);
            let url = match text("url") {
                Some(url) => private_index(url),
                None => return None,
            };
            Some((text("name")?.to_owned(), url))
        })
        .collect();
    for pypi in ["pypi", "PyPI"] {
        urls.entry(pypi.to_owned()).or_insert(None);
    }
    urls
}

/// The tables of an `[[array]]`, or of an array of inline tables.
fn tables(item: Option<&TomlItem>) -> impl Iterator<Item = &dyn TableLike> {
    let tables = item.and_then(TomlItem::as_array_of_tables);
    let inline = item.and_then(TomlItem::as_array);
    tables
        .into_iter()
        .flat_map(|list| list.iter().map(|table| table as &dyn TableLike))
        .chain(inline.into_iter().flat_map(|list| {
            list.iter()
                .filter_map(|value| value.as_inline_table().map(|t| t as &dyn TableLike))
        }))
}

/// The entries of the table at `path`, or none.
fn entries<'a>(
    root: &'a dyn TableLike,
    path: &[&str],
) -> impl Iterator<Item = (&'a str, &'a TomlItem)> {
    nav(root, path)
        .and_then(TomlItem::as_table_like)
        .into_iter()
        .flat_map(|table| table.iter())
}

/// The entries of a table of dependency lists at `path`, or none where there is no such
/// table.
fn groups<'a>(
    root: &'a dyn TableLike,
    path: &[&str],
) -> Result<impl Iterator<Item = (&'a str, &'a TomlItem)>, ParseError> {
    match nav(root, path) {
        Some(item) if !item.is_table_like() => Err(not_a_list(&path.join("."))),
        _ => Ok(entries(root, path)),
    }
}

/// Navigate nested tables along `path`, returning the final item.
fn nav<'a>(root: &'a dyn TableLike, path: &[&str]) -> Option<&'a TomlItem> {
    let mut item = root.get(path[0])?;
    for key in &path[1..] {
        item = item.as_table_like()?.get(key)?;
    }
    Some(item)
}

/// Whether a `setup.py` or `setup.cfg` with this `content` leaves no dependency unread.
///
/// Most of either kind hold something else: a compatibility stub calling `setup()`, or
/// the settings of a linter. And setuptools takes the list from `pyproject`, the
/// `pyproject.toml` beside it, whenever that has a `[project]` table which does not name
/// `dependencies` as dynamic.
#[must_use]
pub fn setup_declares_nothing(content: &str, pyproject: Option<&str>) -> bool {
    let is_static = pyproject
        .and_then(|text| ImDocument::parse(text.to_owned()).ok())
        .is_some_and(|doc| {
            let Some(project) = doc.get("project").and_then(TomlItem::as_table_like) else {
                return false;
            };
            !project
                .get("dynamic")
                .and_then(TomlItem::as_array)
                .is_some_and(|fields| {
                    fields.iter().any(|field| {
                        matches!(
                            field.as_str(),
                            Some("dependencies" | "optional-dependencies")
                        )
                    })
                })
        });
    // `**` is how a program passes arguments it computed.
    is_static
        || ![
            "install_requires",
            "extras_require",
            "setup_requires",
            "tests_require",
            "**",
        ]
        .iter()
        .any(|word| content.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedManifest {
        PyprojectTomlParser.parse(content).unwrap()
    }

    fn find<'a>(m: &'a ParsedManifest, name: &str) -> &'a Item {
        m.items
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    fn sliced<'a>(content: &'a str, item: &Item) -> &'a str {
        let line = content.lines().nth(item.version_line).unwrap();
        &line[item.version_col_start..item.version_col_end]
    }

    #[test]
    fn section_determines_dependency_kind() {
        let content = "[project]\nname = \"app\"\ndependencies = [\"flask>=2.0\"]\n\n[project.optional-dependencies]\npdf = [\"weasyprint>=60\"]\n\n[dependency-groups]\ntest = [\"pytest>=7.0\"]\n\n[tool.poetry.group.dev.dependencies]\nblack = \"^24.0\"\n";
        let m = parse(content);
        assert_eq!(find(&m, "flask").kind, DependencyKind::Normal);
        assert_eq!(find(&m, "weasyprint").kind, DependencyKind::Optional);
        assert_eq!(find(&m, "pytest").kind, DependencyKind::Dev);
        assert_eq!(find(&m, "black").kind, DependencyKind::Dev);
    }

    #[test]
    fn parses_poetry_dependencies() {
        let content = "[tool.poetry.dependencies]\npython = \"^3.10\"\nrequests = \"^2.28\"\nrich = { version = \">=13.0\", optional = true }\nlocal = { path = \"../local\" }\n";
        let m = parse(content);
        assert!(m.items.iter().all(|i| i.name != "python"));
        assert_eq!(find(&m, "requests").version_constraint, "^2.28");
        assert_eq!(sliced(content, find(&m, "requests")), "^2.28");
        assert_eq!(find(&m, "rich").version_constraint, ">=13.0");
        assert_eq!(sliced(content, find(&m, "rich")), ">=13.0");
        assert_eq!(find(&m, "local").source, PackageSource::Local);
    }

    #[test]
    fn parses_pep621_project_dependencies() {
        let content = "[project]\nname = \"app\"\ndependencies = [\n  \"flask>=2.0\",\n  \"requests==2.28.1\",\n]\n\n[project.optional-dependencies]\ndev = [\"pytest>=7.0\"]\n";
        let m = parse(content);
        assert_eq!(find(&m, "flask").version_constraint, ">=2.0");
        assert_eq!(sliced(content, find(&m, "flask")), ">=2.0");
        assert_eq!(find(&m, "requests").version_constraint, "==2.28.1");
        assert_eq!(sliced(content, find(&m, "requests")), "==2.28.1");
        assert_eq!(find(&m, "pytest").version_constraint, ">=7.0");
    }

    #[test]
    fn parses_dependency_groups() {
        let content = "[dependency-groups]\ntest = [\"pytest>=7.0\", \"coverage>=6.0\"]\n";
        let m = parse(content);
        assert_eq!(find(&m, "pytest").version_constraint, ">=7.0");
        assert_eq!(sliced(content, find(&m, "coverage")), ">=6.0");
    }

    /// PEP 518 build requirements are packages like any other. Cargo's
    /// `[build-dependencies]` are read; the Python equivalent was not.
    #[test]
    fn build_system_requires_are_collected() {
        let content = "[build-system]\nrequires = [\"setuptools>=61\", \"wheel\"]\nbuild-backend = \"setuptools.build_meta\"\n";
        let m = PyprojectTomlParser.parse(content).expect("valid TOML");
        let setuptools = m
            .items
            .iter()
            .find(|i| i.name == "setuptools")
            .expect("setuptools");
        assert_eq!(setuptools.kind, DependencyKind::Build);
        assert_eq!(setuptools.version_constraint, ">=61");
        assert!(m.items.iter().any(|i| i.name == "wheel"));
    }

    #[test]
    fn uv_pdm_and_pixi_tables_are_collected() {
        let content = concat!(
            "[tool.uv]\n",
            "dev-dependencies = [\"pytest>=8\"]\n\n",
            "[tool.pdm.dev-dependencies]\n",
            "test = [\"coverage>=7\"]\n\n",
            "[tool.pixi.dependencies]\n",
            "numpy = \">=1.26\"\n\n",
            "[tool.pixi.pypi-dependencies]\n",
            "requests = \">=2.31\"\n",
        );
        let m = PyprojectTomlParser.parse(content).expect("valid TOML");
        for name in ["pytest", "coverage", "requests"] {
            assert!(m.items.iter().any(|i| i.name == name), "{name} missing");
        }
        assert_eq!(
            m.items.iter().find(|i| i.name == "pytest").unwrap().kind,
            DependencyKind::Dev
        );
        // [tool.pixi.dependencies] is a conda table, not a PyPI one.
        assert!(m.items.iter().all(|i| i.name != "numpy"));
    }

    /// A pixi.toml's `[dependencies]` are conda packages resolved from a conda channel;
    /// only `[pypi-dependencies]` are PyPI packages. Checking the conda table against
    /// PyPI asks the wrong registry (or about an unrelated project of the same name).
    #[test]
    fn pixi_toml_reads_pypi_dependencies_and_not_conda_dependencies() {
        let content = concat!(
            "[workspace]\n",
            "channels = [\"conda-forge\"]\n",
            "platforms = [\"linux-64\"]\n\n",
            "[dependencies]\n",
            "python = \">=3.11\"\n",
            "pytorch = \"2.3.*\"\n",
            "libgdal = \">=3.8,<4\"\n",
            "numpy = { version = \">=1.26\", build = \"py311*\" }\n\n",
            "[pypi-dependencies]\n",
            "requests = \">=2.31\"\n",
            "flask = { version = \"~=3.0\", extras = [\"async\"] }\n",
            "local = { path = \"./local\", editable = true }\n",
        );
        let m = parse(content);
        let mut names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["flask", "local", "requests"]);
        let requests = find(&m, "requests");
        assert_eq!(requests.kind, DependencyKind::Normal);
        assert_eq!(requests.source, PackageSource::Registry);
        assert_eq!(sliced(content, requests), ">=2.31");
        assert_eq!(sliced(content, find(&m, "flask")), "~=3.0");
        assert_eq!(find(&m, "local").source, PackageSource::Local);
    }

    /// The same split under `[tool.pixi]` in a pyproject.toml: the conda table is not
    /// read, the PyPI table is.
    #[test]
    fn pyproject_tool_pixi_reads_only_pypi_dependencies() {
        let content = concat!(
            "[tool.pixi.dependencies]\n",
            "cudatoolkit = \"11.8.*\"\n\n",
            "[tool.pixi.pypi-dependencies]\n",
            "httpx = \">=0.27\"\n",
        );
        let m = parse(content);
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["httpx"]);
        assert_eq!(sliced(content, find(&m, "httpx")), ">=0.27");
    }

    /// Poetry's array-of-tables form used to fall through every branch and vanish — no
    /// item, no error, no way to tell it apart from a manifest that never named it.
    #[test]
    fn poetry_multiple_constraint_arrays_are_not_dropped() {
        let content = concat!(
            "[tool.poetry.dependencies]\n",
            "foo = [{version = \"^1.0\", python = \"<3.8\"}, {version = \"^2.0\", python = \">=3.8\"}]\n",
        );
        let m = PyprojectTomlParser.parse(content).expect("valid TOML");
        let foo = m
            .items
            .iter()
            .find(|i| i.name == "foo")
            .expect("foo missing");
        assert_eq!(foo.version_constraint, "^1.0");
        // Reported, but not rewritable: `^1.0` is only the `python<3.8` branch, and
        // rewriting it to the newest major would collapse the marker split.
        assert!(foo.has_position());
        assert!(!foo.is_rewritable());

        assert!(m.items.iter().any(|i| i.version_constraint == "^2.0"));

        // A single-entry array has no split to collapse, and stays rewritable.
        let content = concat!(
            "[tool.poetry.dependencies]\n",
            "bar = [{version = \"^1.0\", python = \"<3.8\"}]\n",
        );
        let m = PyprojectTomlParser.parse(content).expect("valid TOML");
        assert!(m.items.iter().any(|i| i.name == "bar" && i.is_rewritable()));
    }

    /// PDM documents editable entries as `"-e ./sub"` inside its PEP 508 arrays. That is
    /// an installer option and a path, not a registry package named `-e`.
    #[test]
    fn a_pdm_editable_entry_is_not_a_registry_package() {
        let content = concat!(
            "[tool.pdm.dev-dependencies]\n",
            "dev = [\"-e ./sub\", \"-e file:///${PROJECT_ROOT}/lib#egg=lib\", \"pytest>=8\",\n",
            "  \"-e git+https://example.com/x.git@main#egg=x\"]\n",
        );
        assert_eq!(
            read(content),
            [
                row("pytest", ">=8", PackageSource::Registry, None),
                row("x", "", PackageSource::Git, None),
            ]
        );
        assert_eq!(parse(content).items[1].kind, DependencyKind::Dev);
    }

    #[test]
    fn a_setup_file_is_only_unread_when_it_declares_something() {
        let static_list = "[project]\nname = \"a\"\ndependencies = []\n";
        let dynamic = "[project]\nname = \"a\"\ndynamic = [\"version\", \"dependencies\"]\n";
        let declares = "setup(install_requires=[\"flask\"])";
        assert!(setup_declares_nothing(
            "from setuptools import setup\nsetup()\n",
            None
        ));
        assert!(setup_declares_nothing(
            "[flake8]\nmax-line-length = 100\n",
            None
        ));
        assert!(setup_declares_nothing(declares, Some(static_list)));
        assert!(!setup_declares_nothing(declares, None));
        assert!(!setup_declares_nothing(declares, Some(dynamic)));
        assert!(!setup_declares_nothing(declares, Some("[build-system]\n")));
        assert!(!setup_declares_nothing(declares, Some("not toml [")));
        assert!(!setup_declares_nothing("setup(**config)", None));
    }

    fn read(content: &str) -> Vec<(String, String, PackageSource, Option<String>)> {
        let items = PyprojectTomlParser.parse(content).unwrap().items;
        let row = |i: Item| (i.name, i.version_constraint, i.source, i.registry);
        items.into_iter().map(row).collect()
    }

    fn row(
        name: &str,
        version: &str,
        source: PackageSource,
        index: Option<&str>,
    ) -> (String, String, PackageSource, Option<String>) {
        (
            name.to_owned(),
            version.to_owned(),
            source,
            index.map(str::to_owned),
        )
    }

    #[test]
    fn uv_settings_say_where_a_package_comes_from() {
        let content = r#"
[project]
dependencies = ["a>=1", "My_Lib", "forked", "inner==1", "direct @ https://x.example/d.whl"]
[tool.uv]
override-dependencies = ["b==2"]
[tool.uv.sources]
my-lib = { workspace = true }
forked = [{ git = "https://x.example/f", marker = "sys_platform == 'linux'" }]
inner = { index = "corp" }
b = { index = "pypi" }
[[tool.uv.index]]
name = "corp"
url = "https://user:pw@pypi.corp.example/simple"
"#;
        assert_eq!(
            read(content),
            [
                row("a", ">=1", PackageSource::Registry, None),
                row("My_Lib", "", PackageSource::Local, None),
                row("forked", "", PackageSource::Git, None),
                row(
                    "inner",
                    "==1",
                    PackageSource::Registry,
                    Some("pypi.corp.example")
                ),
                row("direct", "", PackageSource::Unidentified, None),
                row("b", "==2", PackageSource::Registry, None),
            ]
        );
        let content = "[project]\ndependencies=[\"a\"]\n[[tool.uv.index]]\nurl=\"https://m.example/s\"\ndefault=true\n";
        assert_eq!(read(content)[0].3.as_deref(), Some("m.example"));
    }

    /// These went to PyPI and OSV as public names.
    #[test]
    fn pdm_and_rye_sources_say_where_a_package_may_come_from() {
        let project = "[project]\ndependencies = [\"a==1\", \"Corp_Lib==2\"]\n";
        let hosts = |settings: &str| -> Vec<Option<String>> {
            let rows = read(&format!("{project}{settings}"));
            rows.into_iter().map(|(.., registry)| registry).collect()
        };
        let corp = Some("pypi.corp.example".to_owned());
        let source = "[[tool.pdm.source]]\nname = \"corp\"\nurl = \"https://u:p@pypi.corp.example/simple\"\n";
        // PDM asks every index for every package.
        assert_eq!(hosts(source), [corp.clone(), corp.clone()]);
        let excluded = format!("{source}exclude_packages = [\"[a-b]\"]\n");
        assert_eq!(hosts(&excluded), [None, corp.clone()]);
        let public = "[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\ninclude_packages = [\"?\"]\n";
        assert_eq!(hosts(&format!("{source}{public}")), [None, corp.clone()]);
        let included = format!("{source}include_packages = [\"corp_*\"]\n{public}");
        assert_eq!(hosts(&included), [None, corp.clone()]);
        assert_eq!(hosts(public), [None, None]);
        let settings = "[[tool.pdm.source]]\nname = \"pypi\"\nverify_ssl = false\n";
        assert_eq!(hosts(settings), [None, None]);
        let elsewhere = "[[tool.pdm.source]]\nname = \"corp\"\n";
        assert_eq!(hosts(elsewhere)[0].as_deref(), Some("corp"));

        let rye = "[[tool.rye.sources]]\nname = \"default\"\nurl = \"https://pypi.corp.example/simple\"\n";
        assert_eq!(hosts(rye), [corp.clone(), corp]);
        let rye = "[tool.rye]\ndev-dependencies = [\"ruff==1\"]\n";
        assert_eq!(
            read(rye),
            [row("ruff", "==1", PackageSource::Registry, None)]
        );
    }

    #[test]
    fn poetry_sources_and_project_entries_are_combined() {
        let content = r#"
[project]
dependencies = ["a>=1", "b>=2"]
[tool.poetry.dependencies]
python = "^3.9"
a = { source = "corp" }
c = { version = "^3", source = "gone" }
[[tool.poetry.source]]
name = "corp"
url = "https://corp.example/simple"
priority = "explicit"
"#;
        assert_eq!(
            read(content),
            [
                row("a", ">=1", PackageSource::Registry, Some("corp.example")),
                row("b", ">=2", PackageSource::Registry, None),
                row("c", "^3", PackageSource::Registry, Some("gone")),
            ]
        );
        let m = PyprojectTomlParser.parse(content).unwrap();
        assert_eq!(m.requires_python.as_deref(), Some("^3.9"));
        let primary = content.replace("explicit", "primary");
        assert_eq!(read(&primary)[1].3.as_deref(), Some("corp.example"));
    }

    #[test]
    fn a_list_left_to_the_build_is_followed_or_is_a_gap() {
        let project = "[project]\nname=\"a\"\ndynamic=[\"version\",\"dependencies\"]\n";
        let m = PyprojectTomlParser.parse(project).unwrap();
        assert_eq!(m.gaps.len(), 1);
        let files = format!(
            "{project}[tool.setuptools.dynamic]\ndependencies = {{ file = [\"r.txt\"] }}\n"
        );
        let m = PyprojectTomlParser.parse(&files).unwrap();
        assert_eq!((m.gaps.len(), m.includes), (0, vec!["r.txt".to_owned()]));
        let m = PyprojectTomlParser
            .parse("[project]\ndynamic=[\"version\"]\n")
            .unwrap();
        assert!(m.gaps.is_empty());
    }

    #[test]
    fn hatch_environments_and_pixi_features_are_read() {
        let content = "[tool.hatch.envs.test]\ndependencies = [\"pytest>=8\"]\n[tool.pixi.feature.gpu.pypi-dependencies]\ntorch = \"*\"\n[tool.pixi.feature.gpu.dependencies]\ncuda = \"12.*\"\npython = \"3.12.*\"\n";
        let m = PyprojectTomlParser.parse(content).unwrap();
        let names: Vec<_> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["torch", "pytest"]);
        assert!(m.gaps[0].detail.contains("names 1 conda"));
    }

    #[test]
    fn an_entry_that_cannot_be_read_is_an_error() {
        for content in [
            "[project]\ndependencies = [\"flask 2.0\"]\n",
            "[tool.poetry.dependencies]\nflask = 2\n",
            "[project]\ndependencies = \"flask\"\n",
            "[project]\ndependencies = [1]\n",
            "[project]\noptional-dependencies = [\"flask\"]\n",
            "[dependency-groups]\ndev = { flask = \"2\" }\n",
            "[build-system]\nrequires = \"setuptools\"\n",
            "[tool.uv]\ndev-dependencies = \"flask\"\n",
            "[tool.rye]\ndev-dependencies = \"flask\"\n",
            "[tool.poetry]\ndependencies = [\"flask\"]\n",
            "[tool.pdm.source]\nurl = \"https://pypi.corp.example/simple\"\n",
            "[tool.pdm]\nsource = [\"https://pypi.corp.example/simple\"]\n",
            "[[tool.pdm.source]]\nurl = \"https://a.example\"\ninclude_packages = \"a\"\n",
        ] {
            assert!(PyprojectTomlParser.parse(content).is_err(), "{content}");
        }
        let m = PyprojectTomlParser.parse("\u{feff}[project]\ndependencies = [\"flask==2.0\"]\n");
        assert_eq!(m.unwrap().items.len(), 1);
    }
}
