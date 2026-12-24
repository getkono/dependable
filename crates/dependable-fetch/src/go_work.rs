//! Go workspaces: what a `go.work` above a module changes about it.

use std::path::Path;

use dependable_core::parsers::GoMod;
use dependable_core::parsers::go_mod::apply_replacements;
use dependable_core::{Gap, GapKind, Item, PackageSource};

use crate::discover::label;

/// The workspace that builds a module.
#[derive(Debug)]
pub(crate) struct GoWork {
    file: GoMod,
    /// The modules it builds from their directories.
    members: Vec<String>,
}

impl GoWork {
    /// The nearest `go.work` above `go_mod`, when it uses that module. Go itself looks
    /// all the way up, and only ever at the nearest.
    pub(crate) fn above(go_mod: &Path) -> Result<Option<Self>, Box<Gap>> {
        let Ok(go_mod) = std::path::absolute(go_mod) else {
            return Ok(None);
        };
        let Some(module) = go_mod.parent() else {
            return Ok(None);
        };
        let Some(path) = module
            .ancestors()
            .map(|dir| dir.join("go.work"))
            .find(|path| path.is_file())
        else {
            return Ok(None);
        };
        let gap = |kind, detail: String| Box::new(Gap::new(kind, label(&path), detail));
        let text = std::fs::read_to_string(&path)
            .map_err(|error| gap(GapKind::Unreadable, error.to_string()))?;
        let file =
            GoMod::parse(&text).map_err(|error| gap(GapKind::Malformed, error.to_string()))?;
        let root = path.parent().unwrap_or(&path);
        let used: Vec<_> = file.uses.iter().map(|dir| root.join(dir)).collect();
        let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !used.iter().any(|dir| same(dir, module)) {
            return Ok(None);
        }
        // A member that cannot be read is reported where it is itself checked.
        let members = used
            .iter()
            .filter_map(|dir| std::fs::read_to_string(dir.join("go.mod")).ok())
            .filter_map(|text| GoMod::parse(&text).ok()?.module)
            .collect();
        Ok(Some(Self { file, members }))
    }

    /// Apply the workspace's own replacements, and mark its members as first-party.
    pub(crate) fn apply(&self, items: &mut [Item]) {
        apply_replacements(items, &self.file);
        for item in items {
            if self.members.iter().any(|m| m == item.declared_name()) {
                item.source = PackageSource::Local;
            }
        }
    }
}
