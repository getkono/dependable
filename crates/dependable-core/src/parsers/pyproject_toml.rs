//! Parser for Python `pyproject.toml` (and pixi's `pyproject.toml`/`pixi.toml`).
//!
//! Handles Poetry tables (`[tool.poetry.dependencies]`, groups, legacy
//! dev-dependencies), PEP 621 `[project.dependencies]` / optional-dependencies
//! arrays, PEP 735 `[dependency-groups]`, and pixi's `[pypi-dependencies]` (top-level
//! in `pixi.toml`, `[tool.pixi.pypi-dependencies]` in `pyproject.toml`).
//! `python`/`requires-python` and `{path=…}`/`{git=…}`/`{url=…}` deps are skipped.
//! pixi's `[dependencies]` tables are conda packages, not PyPI ones, and are not read.

use std::ops::Range;

use toml_edit::{Array, ImDocument, Item as TomlItem, TableLike};

use super::Parser;
use super::position::{line_starts, offset_to_line_col};
use super::requirements_txt::parse_pep508_spec;
use crate::error::ParseError;
use crate::item::{DependencyKind, Item, PackageSource};
use crate::manifest::{ManifestKind, ParsedManifest};

/// Parses `pyproject.toml` / `pixi.toml`.
pub struct PyprojectTomlParser;

impl Parser for PyprojectTomlParser {
    fn parse(&self, content: &str) -> Result<ParsedManifest, ParseError> {
        let doc = ImDocument::parse(content.to_owned())?;
        let root = doc.as_table();
        let starts = line_starts(content);
        let mut items = Vec::new();

        // Poetry: [tool.poetry.dependencies], group tables, legacy dev-dependencies.
        if let Some(t) =
            nav(root, &["tool", "poetry", "dependencies"]).and_then(TomlItem::as_table_like)
        {
            collect_table_deps(t, DependencyKind::Normal, &starts, &mut items);
        }
        if let Some(groups) =
            nav(root, &["tool", "poetry", "group"]).and_then(TomlItem::as_table_like)
        {
            for (_name, group) in groups.iter() {
                if let Some(deps) = group
                    .as_table_like()
                    .and_then(|g| g.get("dependencies"))
                    .and_then(TomlItem::as_table_like)
                {
                    // Any Poetry group is a development grouping (`dev`, `test`, `docs`).
                    collect_table_deps(deps, DependencyKind::Dev, &starts, &mut items);
                }
            }
        }
        if let Some(t) =
            nav(root, &["tool", "poetry", "dev-dependencies"]).and_then(TomlItem::as_table_like)
        {
            collect_table_deps(t, DependencyKind::Dev, &starts, &mut items);
        }

        // PEP 621: [project.dependencies] array + [project.optional-dependencies].
        if let Some(arr) = nav(root, &["project", "dependencies"]).and_then(TomlItem::as_array) {
            collect_pep508_array(arr, DependencyKind::Normal, &starts, &mut items);
        }
        if let Some(t) =
            nav(root, &["project", "optional-dependencies"]).and_then(TomlItem::as_table_like)
        {
            for (_group, value) in t.iter() {
                if let Some(arr) = value.as_array() {
                    // An extra is installed only when the consumer asks for it.
                    collect_pep508_array(arr, DependencyKind::Optional, &starts, &mut items);
                }
            }
        }

        // PEP 735: [dependency-groups].
        if let Some(t) = root
            .get("dependency-groups")
            .and_then(TomlItem::as_table_like)
        {
            for (_group, value) in t.iter() {
                if let Some(arr) = value.as_array() {
                    // PEP 735 groups exist for development workflows, never for install.
                    collect_pep508_array(arr, DependencyKind::Dev, &starts, &mut items);
                }
            }
        }

        // pixi: only `pypi-dependencies` are PyPI packages — top-level in a pixi.toml,
        // under [tool.pixi] in a pyproject.toml. pixi's `[dependencies]` are conda
        // packages resolved from a conda channel, with conda matchspecs rather than
        // PEP 440 specifiers; asking PyPI about them checks the wrong registry (or the
        // wrong project of the same name), so they are deliberately not collected.
        for path in [
            &["pypi-dependencies"][..],
            &["tool", "pixi", "pypi-dependencies"][..],
        ] {
            if let Some(t) = nav(root, path).and_then(TomlItem::as_table_like) {
                collect_table_deps(t, DependencyKind::Normal, &starts, &mut items);
            }
        }

        // PEP 518 build requirements. Cargo's `[build-dependencies]` are read, and these
        // are the same thing for Python: real packages, resolved and installed, and just
        // as capable of carrying an advisory.
        if let Some(arr) = nav(root, &["build-system", "requires"]).and_then(TomlItem::as_array) {
            collect_pep508_array(arr, DependencyKind::Build, &starts, &mut items);
        }

        // uv and PDM development groups.
        if let Some(arr) =
            nav(root, &["tool", "uv", "dev-dependencies"]).and_then(TomlItem::as_array)
        {
            collect_pep508_array(arr, DependencyKind::Dev, &starts, &mut items);
        }
        if let Some(t) =
            nav(root, &["tool", "pdm", "dev-dependencies"]).and_then(TomlItem::as_table_like)
        {
            for (_group, value) in t.iter() {
                if let Some(arr) = value.as_array() {
                    collect_pep508_array(arr, DependencyKind::Dev, &starts, &mut items);
                }
            }
        }

        Ok(ParsedManifest {
            kind: ManifestKind::PyprojectToml,
            items,
            alternate_registries: Vec::new(),
            notices: Vec::new(),
        })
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

/// Collect `name = "spec"` / `name = { version = "spec", … }` style dependency
/// tables (Poetry, pixi), skipping `python` and path/git/url sources.
fn collect_table_deps(
    table: &dyn TableLike,
    kind: DependencyKind,
    starts: &[usize],
    items: &mut Vec<Item>,
) {
    for (name, item) in table.iter() {
        if name == "python" {
            continue;
        }
        if let Some(parsed) = parse_table_dep(name, item, kind, starts) {
            items.push(parsed);
        }
    }
}

fn parse_table_dep(
    name: &str,
    item: &TomlItem,
    kind: DependencyKind,
    starts: &[usize],
) -> Option<Item> {
    // String form: `requests = "^2.0"`.
    if let Some(value) = item.as_value()
        && let Some(version) = value.as_str()
    {
        return Some(make_item(
            name,
            version,
            value.span()?,
            PackageSource::Registry,
            kind,
            starts,
        ));
    }
    // Poetry's multiple-constraint form: an array of tables, each with its own marker
    // (`foo = [{version = "^1.0", python = "<3.8"}, {version = "^2.0", python = ">=3.8"}]`).
    // Markers are not evaluated here, so the first entry that declares a version stands
    // for the dependency — which reports it, where dropping the whole array did not.
    //
    // When more than one entry declares a version, the first is only one branch of a
    // marker split, so its span is collapsed: the dependency is still reported, but
    // `fix --all` no longer rewrites the `python<3.8` branch to the newest major and
    // collapses the split.
    if let Some(array) = item.as_array() {
        let versioned = array
            .iter()
            .filter_map(|value| value.as_inline_table())
            .filter(|table| table.get("version").is_some_and(|v| v.as_str().is_some()))
            .count();
        for value in array.iter() {
            let Some(table) = value.as_inline_table() else {
                continue;
            };
            if table.contains_key("path") || table.contains_key("url") {
                return Some(skip_item(name, PackageSource::Local, kind));
            }
            if table.contains_key("git") {
                return Some(skip_item(name, PackageSource::Git, kind));
            }
            if let Some(version_value) = table.get("version")
                && let Some(version) = version_value.as_str()
                && let Some(span) = version_value.span()
            {
                let mut parsed =
                    make_item(name, version, span, PackageSource::Registry, kind, starts);
                if versioned > 1 {
                    parsed.version_col_end = parsed.version_col_start;
                }
                return Some(parsed);
            }
        }
        return None;
    }
    // Inline table / `[tool.poetry.dependencies.x]`.
    if let Some(table) = item.as_table_like() {
        if table.contains_key("path") || table.contains_key("url") {
            return Some(skip_item(name, PackageSource::Local, kind));
        }
        if table.contains_key("git") {
            return Some(skip_item(name, PackageSource::Git, kind));
        }
        if let Some(version_item) = table.get("version")
            && let Some(version) = version_item.as_str()
        {
            return Some(make_item(
                name,
                version,
                version_item.span()?,
                PackageSource::Registry,
                kind,
                starts,
            ));
        }
    }
    None
}

/// Collect a PEP 508 string array (`["flask>=2.0", "requests"]`).
fn collect_pep508_array(
    array: &Array,
    kind: DependencyKind,
    starts: &[usize],
    items: &mut Vec<Item>,
) {
    for value in array.iter() {
        if let Some(spec) = value.as_str()
            && let Some(span) = value.span()
            && let Some((name, constraint, version_offset)) = parse_pep508_spec(spec)
        {
            let global_start = span.start + 1 + version_offset; // +1 skips the opening quote
            let (line, col_start) = offset_to_line_col(starts, global_start);
            items.push(Item {
                name,
                version_constraint: constraint.to_string(),
                source: PackageSource::Registry,
                version_line: line,
                version_col_start: col_start,
                version_col_end: col_start + constraint.len(),
                registry: None,
                alias: None,
                locked_version: None,
                kind,
            });
        }
    }
}

/// Build an item from a quoted version value's span (quotes excluded).
fn make_item(
    name: &str,
    version: &str,
    span: Range<usize>,
    source: PackageSource,
    kind: DependencyKind,
    starts: &[usize],
) -> Item {
    let inner_start = span.start + 1;
    let inner_end = span.end.saturating_sub(1);
    let (line, col_start) = offset_to_line_col(starts, inner_start);
    Item {
        name: name.to_owned(),
        version_constraint: version.to_owned(),
        source,
        version_line: line,
        version_col_start: col_start,
        version_col_end: col_start + inner_end.saturating_sub(inner_start),
        registry: None,
        alias: None,
        locked_version: None,
        kind,
    }
}

fn skip_item(name: &str, source: PackageSource, kind: DependencyKind) -> Item {
    Item {
        name: name.to_owned(),
        version_constraint: String::new(),
        source,
        version_line: 0,
        version_col_start: 0,
        version_col_end: 0,
        registry: None,
        alias: None,
        locked_version: None,
        kind,
    }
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
            "dev = [\"-e ./sub\", \"-e file:///${PROJECT_ROOT}/lib#egg=lib\", \"pytest>=8\"]\n",
        );
        let m = PyprojectTomlParser.parse(content).expect("valid TOML");
        let names: Vec<&str> = m.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["pytest"]);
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
}
