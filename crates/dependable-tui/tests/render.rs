//! Render tests using ratatui's `TestBackend`.
//!
//! No real terminal is involved, so these run identically on Linux, macOS, and
//! Windows in CI. They assert on what the user can actually read.

use std::collections::BTreeMap;
use std::path::PathBuf;

use dependable_fetch::core::{LockedPackage, ResolvedLockfile};
use dependable_fetch::{
    DependencyGraph, DependencyStatus, Ecosystem, GraphSource, Owner, OwnerKind, PackageMetadata,
};
use dependable_tui::app::{Action, App};
use dependable_tui::model::{PackageData, PackageFacts, PackageKey, Project, key};
use dependable_tui::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;

const CRATES_IO: &str = "registry+https://index.crates.io";

/// The key of the one dependency these projects have.
fn serde() -> PackageKey {
    key(Ecosystem::Rust, "serde", "1.0.0", Some(CRATES_IO))
}

/// `PackageMetadata` is `#[non_exhaustive]`, so it is built by assignment.
fn metadata() -> PackageMetadata {
    let mut meta = PackageMetadata::default();
    meta.description = Some("Serialization framework".to_owned());
    meta.repository = Some("https://github.com/serde-rs/serde".to_owned());
    meta.license = Some("MIT OR Apache-2.0".to_owned());
    meta.owners = vec![
        {
            let mut owner = Owner::named("David Tolnay");
            owner.login = Some("dtolnay".to_owned());
            owner.url = Some("https://github.com/dtolnay".to_owned());
            owner
        },
        {
            let mut owner = Owner::default();
            owner.login = Some("oli-obk".to_owned());
            owner
        },
        {
            let mut owner = Owner::named("libs");
            owner.kind = OwnerKind::Team;
            owner
        },
    ];
    meta.published = std::collections::BTreeMap::from([
        ("1.0.0".to_owned(), "2021-03-04T00:00:00Z".to_owned()),
        ("2.0.0".to_owned(), "2025-11-12T00:00:00Z".to_owned()),
    ]);
    meta.latest_published = Some("2025-11-12T00:00:00Z".to_owned());
    meta.downloads = Some(5_000_000);
    meta
}

fn project(source: GraphSource) -> Project {
    let packages = vec![
        LockedPackage::new(
            "app".into(),
            Some("0.1.0".into()),
            None,
            vec!["serde".into()],
        ),
        LockedPackage::new(
            "serde".into(),
            Some("1.0.0".into()),
            Some(CRATES_IO.into()),
            Vec::new(),
        ),
    ];
    let resolved = ResolvedLockfile::from_packages(packages);
    let names = std::iter::once("app".to_owned()).collect();
    Project {
        manifest: PathBuf::from("Cargo.toml"),
        label: "Cargo.toml".to_owned(),
        ecosystem: Ecosystem::Rust,
        graph: DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned()]),
        source,
        nested_roots: BTreeMap::new(),
    }
}

/// Render `app` into an 100x30 buffer and return it as plain text.
fn render(app: &mut App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| {
            ui::draw(frame, app);
        })
        .expect("draw succeeds");
    terminal
        .backend()
        .buffer()
        .content()
        .chunks(100)
        .map(|row| {
            row.iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render `app` and return the screen as lines, with the geometry that frame
/// reported for resolving pointer positions.
fn render_with_geometry(app: &mut App) -> (Vec<String>, ui::Geometry) {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    let mut geometry = ui::Geometry::default();
    terminal
        .draw(|frame| {
            geometry = ui::draw(frame, app);
        })
        .expect("draw succeeds");
    let lines = terminal
        .backend()
        .buffer()
        .content()
        .chunks(100)
        .map(|row| {
            row.iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>()
        })
        .collect();
    (lines, geometry)
}

/// Render `app` and return every styled cell on screen.
fn styled_cells(app: &mut App) -> Vec<ratatui::buffer::Cell> {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| {
            ui::draw(frame, app);
        })
        .expect("draw succeeds");
    terminal.backend().buffer().content().to_vec()
}

#[test]
fn the_selected_row_is_never_marked_by_a_background_alone() {
    // The regression this guards: selection set only a background and left the
    // row's own foreground on top of it, so on a light terminal the selected
    // row was dark text on a dark bar. Whichever tier is in force, the row must
    // be distinguished, and never by a background with no foreground to match.
    use ratatui::style::{Color, Modifier};

    let mut app = App::new(vec![project(GraphSource::Lockfile)]);

    // Found rather than indexed by position, so adding chrome above the panes
    // does not silently turn this into an assertion about a different row.
    let cells = styled_cells(&mut app);
    let marked = cells
        .iter()
        .find(|c| c.bg != Color::Reset || c.modifier.contains(Modifier::REVERSED))
        .expect("the selected row is distinguished somehow");

    if marked.bg == Color::Reset {
        // The 16-colour tier reverses, which is legible by construction.
        assert!(marked.modifier.contains(Modifier::REVERSED));
        return;
    }
    assert_ne!(
        marked.fg,
        Color::Reset,
        "a selection background with no foreground is the illegible case"
    );
    assert_ne!(
        marked.fg, marked.bg,
        "selected text must not match the bar it sits on"
    );
}

#[test]
fn the_tree_and_detail_panes_both_render() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    let screen = render(&mut app);
    assert!(screen.contains("dependencies"), "{screen}");
    assert!(screen.contains("details"), "{screen}");
    assert!(screen.contains("Cargo.toml"), "{screen}");
    assert!(screen.contains("app"), "{screen}");
}

#[test]
fn expanding_shows_the_dependency_and_its_version() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    let screen = render(&mut app);
    assert!(screen.contains("serde"), "{screen}");
    assert!(screen.contains("1.0.0"), "{screen}");
}

#[test]
fn a_shallow_graph_says_why_it_is_shallow() {
    // The user must never read "no dependencies" where we mean "we cannot tell".
    let mut app = App::new(vec![project(GraphSource::Unsupported)]);
    let screen = render(&mut app);
    assert!(
        screen.contains("records no dependency edges"),
        "the caveat must be visible: {screen}"
    );
}

#[test]
fn a_missing_lockfile_is_reported_differently_from_an_unsupported_one() {
    let mut app = App::new(vec![project(GraphSource::Manifests)]);
    let screen = render(&mut app);
    assert!(screen.contains("no lockfile found"), "{screen}");
}

#[test]
fn metadata_is_rendered_when_it_arrives() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1)); // select serde

    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(metadata()),
            latest: Some("1.0.9".to_owned()),
            status: Some(DependencyStatus::UpdateAvailable),
            vulnerabilities: vec!["RUSTSEC-2020-0001".to_owned()],
            verified: true,
            public_page: false,
            warnings: Vec::new(),
        })),
    );

    let screen = render(&mut app);
    assert!(screen.contains("serde-rs/serde"), "repository: {screen}");
    assert!(screen.contains("MIT OR Apache-2.0"), "license: {screen}");
    assert!(screen.contains("David Tolnay"), "owners: {screen}");
    assert!(screen.contains("5.0M"), "downloads: {screen}");
    assert!(screen.contains("RUSTSEC-2020-0001"), "advisory: {screen}");
    assert!(screen.contains("update available"), "status: {screen}");
}

/// Select `serde` and hand it a completed lookup, as the metadata test does.
fn app_with_serde_metadata() -> App {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(metadata()),
            latest: Some("2.0.0".to_owned()),
            status: Some(DependencyStatus::UpdateAvailable),
            vulnerabilities: Vec::new(),
            verified: true,
            public_page: false,
            warnings: Vec::new(),
        })),
    );
    app
}

#[test]
fn each_owner_is_shown_with_the_identifiers_the_registry_published() {
    let mut app = app_with_serde_metadata();
    let screen = render(&mut app);

    assert!(
        screen.contains("David Tolnay (@dtolnay)"),
        "a name and a login are both shown: {screen}"
    );
    assert!(
        screen.contains("@oli-obk"),
        "an owner known only by login is shown by it: {screen}"
    );
    assert!(
        screen.contains("[team]"),
        "a team owner is marked as one: {screen}"
    );
}

#[test]
fn the_publish_date_describes_the_resolved_version_not_the_newest() {
    // The bug this guards: `published` printed the newest release's date
    // directly beneath `resolved`, so a project pinned to 1.0.0 was shown
    // 2.0.0's release date as its own.
    let mut app = app_with_serde_metadata();
    let screen = render(&mut app);

    assert!(
        screen.contains("2021-03-04"),
        "1.0.0's own publish date: {screen}"
    );
    assert!(
        screen.contains("2025-11-12"),
        "2.0.0's release date, labelled separately: {screen}"
    );
    assert!(
        screen.contains("ago)"),
        "each date carries its age in parentheses: {screen}"
    );
}

#[test]
fn the_latest_release_is_not_repeated_when_it_is_the_resolved_one() {
    // Nothing is learned from the same date twice under two labels.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));

    let mut meta = metadata();
    meta.published =
        std::collections::BTreeMap::from([("1.0.0".to_owned(), "2021-03-04T00:00:00Z".to_owned())]);
    meta.latest_published = Some("2021-03-04T00:00:00Z".to_owned());
    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(meta),
            latest: Some("1.0.0".to_owned()),
            status: Some(DependencyStatus::UpToDate),
            vulnerabilities: Vec::new(),
            verified: true,
            public_page: false,
            warnings: Vec::new(),
        })),
    );

    let screen = render(&mut app);
    assert!(screen.contains("published"), "{screen}");
    assert!(
        !screen.contains("released"),
        "the latest release is the resolved one, so it is not repeated: {screen}"
    );
}

#[test]
fn an_unpublished_field_says_so_rather_than_rendering_blank() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(PackageMetadata::default()),
            ..PackageFacts::default()
        })),
    );
    let screen = render(&mut app);
    assert!(screen.contains("not published"), "{screen}");
}

#[test]
fn a_failed_lookup_is_shown_with_a_way_to_retry() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    app.set_data(
        serde(),
        PackageData::Failed("connection refused".to_owned()),
    );
    let screen = render(&mut app);
    assert!(screen.contains("could not load"), "{screen}");
    assert!(screen.contains("connection refused"), "{screen}");
    assert!(screen.contains("press r to try again"), "{screen}");
}

#[test]
fn the_help_overlay_lists_the_keys() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::ToggleHelp);
    let screen = render(&mut app);
    assert!(screen.contains("keys"), "{screen}");
    assert!(screen.contains("quit"), "{screen}");
    assert!(screen.contains("search by glob"), "{screen}");
}

#[test]
fn the_search_line_shows_the_query_being_typed() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::BeginSearch);
    for c in "serde".chars() {
        app.apply(Action::SearchInput(c));
    }
    let screen = render(&mut app);
    assert!(screen.contains("/serde"), "{screen}");
}

#[test]
fn an_empty_workspace_renders_without_panicking() {
    let mut app = App::new(Vec::new());
    let screen = render(&mut app);
    assert!(screen.contains("nothing to show"), "{screen}");
}

#[test]
fn a_tiny_terminal_does_not_panic() {
    // Users resize to absurd sizes; a panic here leaves the terminal broken.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    for (w, h) in [(1, 1), (4, 3), (20, 5), (200, 60)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        terminal
            .draw(|frame| {
                ui::draw(frame, &mut app);
            })
            .unwrap_or_else(|e| panic!("{w}x{h} failed: {e}"));
    }
}

#[test]
fn a_workspace_member_is_never_shown_registry_data() {
    // Regression: `app 0.1.0` is this repository's own crate. crates.io has an
    // unrelated crate called `app`, and showing its description, license and
    // "update available" here would be actively misleading.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1)); // the workspace member
    let screen = render(&mut app);
    // Asserted on a fragment short enough not to wrap in the test pane.
    assert!(
        screen.contains("member of this workspace"),
        "it must say why nothing is shown: {screen}"
    );
    assert!(
        !screen.contains("fetching"),
        "and must not sit there pretending to fetch: {screen}"
    );
}

#[test]
fn a_url_is_written_as_a_clickable_link_showing_its_readable_form() {
    use ratatui::buffer::CellWidth;

    let mut app = app_with_serde_metadata();
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| {
            ui::draw(frame, &mut app);
        })
        .expect("draw succeeds");
    let buffer = terminal.backend().buffer();

    // By its URL, not by position: the pane writes several links, and this is
    // an assertion about how one of them is built.
    let link = buffer
        .content()
        .iter()
        .find(|cell| {
            cell.symbol()
                .contains("\u{1b}]8;;https://github.com/serde-rs/serde")
        })
        .expect("the repository was written as a hyperlink");

    assert!(
        link.symbol()
            .contains("\u{1b}]8;;https://github.com/serde-rs/serde\u{1b}\\"),
        "the full URL is the target: {:?}",
        link.symbol()
    );
    assert!(
        link.symbol().contains("github.com/serde-rs/serde"),
        "the readable form is the visible text: {:?}",
        link.symbol()
    );
    assert!(
        link.symbol().contains("\u{1b}]8;;\u{1b}\\"),
        "the link is terminated: {:?}",
        link.symbol()
    );
    // The cell claims the rest of its row so a shorter link cannot leave the
    // tail of a longer one behind; the label itself is what is visible.
    assert!(
        link.cell_width() >= "github.com/serde-rs/serde".len() as u16,
        "the cell reports screen columns, not the length of its escapes"
    );
}

#[test]
fn a_link_does_not_change_how_many_columns_the_pane_uses() {
    // The escapes live inside one cell's symbol, which declares the width of
    // its visible text. Walking a row the way the diff does -- stepping over
    // the columns a forced-width cell covers -- must still total the terminal
    // width. If the accounting were wrong, everything after a link on that line
    // would be shifted.
    use ratatui::buffer::CellWidth;

    let mut app = app_with_serde_metadata();
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| {
            ui::draw(frame, &mut app);
        })
        .expect("draw succeeds");
    let buffer = terminal.backend().buffer();

    let mut rows_with_links = 0;
    for y in 0..30u16 {
        let mut columns = 0u16;
        let mut x = 0u16;
        let mut linked = false;
        while x < 100 {
            let cell = &buffer[(x, y)];
            linked |= cell.symbol().contains("\u{1b}]8;;");
            let width = cell.cell_width().max(1);
            columns += width;
            x += width;
        }
        assert_eq!(columns, 100, "row {y} does not total the terminal width");
        rows_with_links += u32::from(linked);
    }
    assert!(rows_with_links > 0, "the fixture renders at least one link");
}

#[test]
fn pressing_o_asks_for_the_packages_repository() {
    let mut app = app_with_serde_metadata();
    assert_eq!(
        app.selected_url().as_deref(),
        Some("https://github.com/serde-rs/serde"),
        "the repository is the link a reader most likely wants"
    );

    app.apply(Action::OpenLink);
    assert_eq!(
        app.take_open_request().as_deref(),
        Some("https://github.com/serde-rs/serde")
    );
    assert_eq!(
        app.take_open_request(),
        None,
        "the request is taken once, not repeated every frame"
    );
}

#[test]
fn pressing_o_on_a_package_with_no_link_says_so() {
    // A key that silently does nothing reads as broken.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::OpenLink);
    assert_eq!(app.take_open_request(), None);
    assert!(app.message.is_some(), "the user is told why nothing opened");
}

#[test]
fn the_header_names_the_product_and_what_was_scanned() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.root = Some(PathBuf::from("/home/dev/acme"));

    let screen = render(&mut app);
    let header = screen.lines().next().expect("a header row");

    assert!(
        header.starts_with("dependable"),
        "the wordmark is hard left: {header:?}"
    );
    assert!(header.contains("/home/dev/acme"), "{header:?}");
    assert!(header.contains("packages"), "{header:?}");
}

#[test]
fn the_wordmark_is_the_only_thing_in_the_brand_colour() {
    // The brand colour identifies the product; spending it on ordinary labels
    // would stop it doing that.
    use dependable_tui::theme::{self, Token};

    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.root = Some(PathBuf::from("/home/dev/acme"));
    let cells = styled_cells(&mut app);

    let brand = theme::fg(Token::Brand).fg.expect("the brand has a colour");
    let painted: String = cells
        .iter()
        .filter(|cell| cell.fg == brand)
        .map(ratatui::buffer::Cell::symbol)
        .collect();
    assert_eq!(painted, "dependable", "brand-coloured cells: {painted:?}");
}

#[test]
fn the_header_omits_a_path_it_was_never_given() {
    // Before discovery reports back there is nothing to name, and inventing a
    // path would be worse than leaving the space empty.
    let mut app = App::new(Vec::new());
    let screen = render(&mut app);
    let header = screen.lines().next().expect("a header row");
    assert_eq!(header.trim(), "dependable", "{header:?}");
}

/// The character column a substring starts at.
///
/// Not the byte offset: the panes are drawn with box-drawing characters, which
/// are three bytes each, so byte offsets do not line up with screen columns.
fn column_of(line: &str, needle: &str) -> Option<usize> {
    let byte = line.find(needle)?;
    Some(line[..byte].chars().count())
}

/// The tree pane's share of a rendered line, as characters.
fn tree_part(line: &str, width: usize) -> String {
    line.chars().take(width).collect()
}

#[test]
fn the_tree_is_laid_out_in_aligned_columns() {
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);

    let screen = render(&mut app);
    let heading = screen
        .lines()
        .find(|line| line.contains("NAME"))
        .expect("a column heading row");

    let name = column_of(heading, "NAME").expect("NAME");
    let version = column_of(heading, "VERSION").expect("VERSION");
    let age = column_of(heading, "AGE").expect("AGE");
    let status = column_of(heading, "STATUS").expect("STATUS");
    assert!(
        name < version && version < age && age < status,
        "columns are ordered left to right: {heading:?}"
    );

    // Every version sits under the VERSION heading, which is the whole point of
    // the layout: a reader scans one column instead of hunting along each row.
    // Only the tree pane is searched -- the detail pane prints versions too.
    let tree_width = status + "STATUS".len();
    let versions: Vec<usize> = screen
        .lines()
        .map(|line| tree_part(line, tree_width))
        .filter_map(|line| column_of(&line, "0.1.0").or_else(|| column_of(&line, "1.0.0")))
        .collect();
    assert!(!versions.is_empty(), "some versions render: {screen}");
    for column in versions {
        assert_eq!(column, version, "a version is out of its column: {screen}");
    }
}

#[test]
fn a_local_package_reports_its_origin_in_the_status_column() {
    // The freshness badge and the origin never apply to the same row, so they
    // share a column rather than the origin crowding out the name.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);

    let screen = render(&mut app);
    let heading = screen
        .lines()
        .find(|line| line.contains("NAME"))
        .expect("a column heading row");
    let status = column_of(heading, "STATUS").expect("STATUS");

    let row = screen
        .lines()
        // Wide enough to include the whole status column, not just its heading.
        .map(|line| tree_part(line, status + "workspace".len()))
        .find(|line| line.contains("workspace"))
        .expect("the workspace member");
    assert_eq!(
        column_of(&row, "workspace"),
        Some(status),
        "the origin sits in the status column: {row:?}"
    );
}

#[test]
fn switching_to_a_package_with_less_to_say_leaves_nothing_behind() {
    // Redrawing is a diff against the previous frame, and a forced-width cell
    // makes the diff step over columns it never compares. A package with long
    // values must not leave fragments of them behind the next one's short ones.
    let mut app = app_with_serde_metadata();
    let _ = render(&mut app);

    let mut sparse = PackageMetadata::default();
    sparse.description = Some("tiny".to_owned());
    sparse.repository = Some("https://ex.io/a".to_owned());
    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(sparse),
            latest: Some("1.0.0".to_owned()),
            status: Some(DependencyStatus::UpToDate),
            vulnerabilities: Vec::new(),
            verified: true,
            public_page: false,
            warnings: Vec::new(),
        })),
    );

    let screen = render(&mut app);
    for fragment in [
        "serde-rs",
        "dtolnay",
        "oli-obk",
        "team",
        "5.0M",
        "2021-03-04",
        "Serialization",
    ] {
        assert!(
            !screen.contains(fragment),
            "{fragment:?} survived from the previous package:\n{screen}"
        );
    }
}

#[test]
fn a_click_lands_on_the_row_the_frame_actually_drew() {
    // The regression this guards: the pointer mapping was written before the
    // tree grew a column header, and only the table learned about it. Every
    // click and hover then resolved one row too high, so clicking a parent
    // selected the child underneath it.
    //
    // Asserted against the buffer rather than against a second guess at the
    // layout: the only claim `Geometry` makes is about where this frame put
    // things, so the frame is what has to be asked.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);

    let names: Vec<String> = app.rows().iter().map(|row| row.name.clone()).collect();
    assert_eq!(names, ["Cargo.toml", "app", "serde"], "the fixture");

    let (lines, geometry) = render_with_geometry(&mut app);
    // Only the tree's half of each line: the detail pane names the selection
    // too, and a row must be found by where it was drawn, not by its text.
    let tree_of = |line: &str| line.chars().take(50).collect::<String>();

    for (index, name) in names.iter().enumerate() {
        let y = lines
            .iter()
            .position(|line| tree_of(line).contains(name.as_str()))
            .unwrap_or_else(|| panic!("{name} is on screen:\n{}", lines.join("\n")));
        assert_eq!(
            geometry.row_at(3, u16::try_from(y).expect("in range")),
            Some(index),
            "clicking the line {name} was drawn on selects {name}"
        );
    }

    let header = lines
        .iter()
        .position(|line| tree_of(line).contains("NAME"))
        .expect("the column header is on screen");
    assert_eq!(
        geometry.row_at(3, u16::try_from(header).expect("in range")),
        None,
        "the column header is not a row"
    );
}

/// Every hyperlink target on screen for `app`.
fn link_targets(app: &mut App) -> Vec<String> {
    styled_cells(app)
        .iter()
        .filter_map(|cell| {
            let symbol = cell.symbol();
            let rest = symbol.strip_prefix("\u{1b}]8;;")?;
            Some(rest.split('\u{1b}').next()?.to_owned())
        })
        .filter(|url| !url.is_empty())
        .collect()
}

#[test]
fn a_package_links_to_its_own_page_on_the_registry() {
    // The one URL that always exists. It is derived from the name rather than
    // fetched, so it is on screen before anything has been looked up.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1)); // serde, with no metadata loaded

    let screen = render(&mut app);
    assert!(screen.contains("registry"), "{screen}");
    assert!(screen.contains("crates.io/crates/serde"), "{screen}");
    assert!(
        link_targets(&mut app).contains(&"https://crates.io/crates/serde".to_owned()),
        "and it is clickable"
    );
}

#[test]
fn the_resolved_version_links_to_that_versions_page() {
    // The package page describes the newest release, which is a different set
    // of facts when the project is several versions behind.
    let mut app = app_with_serde_metadata();
    assert!(
        link_targets(&mut app).contains(&"https://crates.io/crates/serde/1.0.0".to_owned()),
        "the resolved version, not the latest one"
    );
}

#[test]
fn a_package_that_published_no_docs_url_still_links_to_docs_rs() {
    // docs.rs builds documentation for every crate it hosts, so the page is a
    // fact about the ecosystem rather than a claim about the registry record.
    let mut app = app_with_serde_metadata();
    assert_eq!(
        metadata().documentation,
        None,
        "the fixture publishes no documentation URL"
    );

    let screen = render(&mut app);
    assert!(screen.contains("docs.rs/serde/1.0.0"), "{screen}");
    assert!(
        link_targets(&mut app).contains(&"https://docs.rs/serde/1.0.0".to_owned()),
        "and the ecosystem's own docs host is what it points at"
    );
}

#[test]
fn a_workspace_member_is_never_linked_to_a_registry_page() {
    // `app 0.1.0` is this repository's own crate; crates.io has an unrelated
    // crate called `app`, and linking to it would send the reader somewhere
    // actively wrong.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));

    let screen = render(&mut app);
    assert!(!screen.contains("crates.io"), "{screen}");
    assert!(
        link_targets(&mut app).is_empty(),
        "and nothing is clickable"
    );

    app.apply(Action::OpenLink);
    assert_eq!(app.take_open_request(), None, "and `o` opens nothing");
}

#[test]
fn pressing_o_falls_back_to_the_registry_page() {
    // A package the registry published no links for, and one nothing has been
    // looked up for yet, both still have somewhere to send the reader.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1)); // serde, unfetched

    app.apply(Action::OpenLink);
    assert_eq!(
        app.take_open_request().as_deref(),
        Some("https://crates.io/crates/serde")
    );
}

#[test]
fn a_lookup_in_flight_spins_in_both_panes() {
    // A static `loading…` cannot be told apart from a hung one.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    app.set_data(serde(), PackageData::Loading);
    assert!(app.busy(), "a request is in flight, so the UI owes frames");

    // Asserted on whichever frame the render happened to land on rather than on
    // one read from the clock beforehand, which would flake whenever the two
    // straddled a period boundary.
    let screen = render(&mut app);
    let glyph = spinner_before(&screen, " fetching from Rust…");
    assert_eq!(
        screen.matches(glyph).count(),
        2,
        "the tree's status column shows the same frame: {screen}"
    );
}

/// The glyph drawn immediately before `text` on screen.
fn spinner_before(screen: &str, text: &str) -> char {
    let line = screen
        .lines()
        .find(|line| line.contains(text))
        .unwrap_or_else(|| panic!("{text} is on screen:\n{screen}"));
    let head = &line[..line.find(text).expect("just matched")];
    let glyph = head.chars().last().expect("something precedes it");
    assert!(
        !glyph.is_ascii(),
        "a spinner frame, not text: {glyph:?} in {line:?}"
    );
    glyph
}

#[test]
fn a_settled_ui_owes_no_frames() {
    // The spinner shortens the event loop's poll; leaving it turning over a
    // finished lookup would wake the process forever.
    let app = app_with_serde_metadata();
    assert!(!app.busy());
    assert!(!app.animating());
}

#[test]
fn a_selection_waiting_on_its_first_request_is_busy() {
    // Nothing is in flight yet during the settling delay, but the pane already
    // says it is fetching, and a spinner drawn without being stepped looks like
    // a freeze.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    assert!(app.busy());
}

#[test]
fn discovery_spins_in_the_status_bar() {
    let mut app = App::new(Vec::new());
    app.scanning = true;
    assert!(app.busy());

    let screen = render(&mut app);
    spinner_before(&screen, " scanning for projects…");
}

#[test]
fn a_url_a_registry_recorded_as_blank_is_not_shown_or_opened() {
    // crates.io and npm alike store an unset field as "". Taken at face value
    // it wins over the populated field behind it, renders as a label with
    // nothing after it, and opens as a bare `https://`.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));

    let mut meta = PackageMetadata::default();
    meta.repository = Some(String::new());
    meta.homepage = Some("https://serde.rs".to_owned());
    app.set_data(
        serde(),
        PackageData::Ready(Box::new(PackageFacts {
            metadata: Some(meta),
            ..PackageFacts::default()
        })),
    );

    let screen = render(&mut app);
    assert!(
        screen.contains("repository  not published"),
        "a blank field is one the registry did not publish: {screen}"
    );
    assert_eq!(
        app.selected_url().as_deref(),
        Some("https://serde.rs"),
        "and the populated field behind it is what `o` opens"
    );
}

#[test]
fn a_registry_that_publishes_no_metadata_still_offers_the_docs_it_builds() {
    // pub.dev and NuGet publish no metadata this tool reads, so the docs link
    // for those ecosystems is only ever the derived one.
    let mut app = App::new(vec![project(GraphSource::Lockfile)]);
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));
    app.set_data(serde(), PackageData::Ready(Box::default()));

    let screen = render(&mut app);
    assert!(
        screen.contains("publishes no package metadata"),
        "it still says so: {screen}"
    );
    assert!(
        link_targets(&mut app).contains(&"https://docs.rs/serde/1.0.0".to_owned()),
        "and the page the ecosystem builds is offered anyway"
    );
}

/// Two workspace members, `a` -> `b`, so `b` has a tree of its own.
fn two_members() -> App {
    let packages = vec![
        LockedPackage::new("a".into(), Some("0.1.0".into()), None, vec!["b".into()]),
        LockedPackage::new("b".into(), Some("0.1.0".into()), None, vec!["serde".into()]),
        LockedPackage::new(
            "serde".into(),
            Some("1.0.0".into()),
            Some(CRATES_IO.into()),
            Vec::new(),
        ),
    ];
    let resolved = ResolvedLockfile::from_packages(packages);
    let names = ["a".to_owned(), "b".to_owned()].into_iter().collect();
    App::new(vec![Project {
        manifest: PathBuf::from("Cargo.toml"),
        label: "Cargo.toml".to_owned(),
        ecosystem: Ecosystem::Rust,
        graph: DependencyGraph::from_resolved(&resolved, &names, &["a".to_owned(), "b".to_owned()]),
        source: GraphSource::Lockfile,
        nested_roots: BTreeMap::new(),
    }])
}

#[test]
fn a_pointer_row_says_where_the_crate_is_shown() {
    let mut app = two_members();
    app.apply(Action::Move(1));
    app.apply(Action::Expand); // a -> b
    let screen = render(&mut app);

    let pointer = screen
        .lines()
        .find(|line| line.contains("(see root)"))
        .unwrap_or_else(|| panic!("a pointer row is drawn; {screen}"));
    assert!(pointer.contains('b'), "{pointer}");
    assert!(
        pointer.contains('\u{2197}'),
        "the marker distinguishes it from an expandable row; {pointer}"
    );
    // `serde` lives under `b`'s own entry, which is still closed.
    assert!(!screen.contains("serde"), "{screen}");
}

#[test]
fn a_pointer_keeps_the_columns_aligned() {
    let mut app = two_members();
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    let screen = render(&mut app);

    let heading = screen
        .lines()
        .find(|line| line.contains("NAME"))
        .expect("a column heading row");
    let version = column_of(heading, "VERSION").expect("VERSION");
    let tree_width = column_of(heading, "STATUS").expect("STATUS") + "STATUS".len();

    // The pointer's marker and its ` (see root)` tag both live in the name
    // column, so the columns beside it must not shift.
    let versions: Vec<usize> = screen
        .lines()
        .map(|line| tree_part(line, tree_width))
        .filter_map(|line| column_of(&line, "0.1.0"))
        .collect();
    assert_eq!(versions.len(), 3, "`a`, the pointer, and `b`: {screen}");
    for column in versions {
        assert_eq!(column, version, "a version is out of its column: {screen}");
    }
}

/// A project whose graph came from manifests alone: a registry dependency is
/// named, but nothing ever read a version for it. This is what every Gradle,
/// `pom.xml`, `*.csproj`, and `mix.exs` project produces, and every Cargo
/// workspace with no `Cargo.lock`.
fn version_less_project() -> Project {
    let packages = vec![
        LockedPackage::new("app".into(), None, None, vec!["serde".into()]),
        LockedPackage::new("serde".into(), None, Some(CRATES_IO.into()), Vec::new()),
    ];
    let resolved = ResolvedLockfile::from_packages(packages);
    let names = std::iter::once("app".to_owned()).collect();
    Project {
        manifest: PathBuf::from("build.gradle.kts"),
        label: "build.gradle.kts".to_owned(),
        ecosystem: Ecosystem::Rust,
        graph: DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned()]),
        source: GraphSource::Unsupported,
        nested_roots: BTreeMap::new(),
    }
}

/// The STATUS cell of the row naming `package`, as the user reads it.
///
/// Read out of the column rather than searched for anywhere on screen, so that
/// a word appearing in a caveat or the detail pane cannot stand in for a badge.
fn status_cell_of(screen: &str, package: &str) -> String {
    let heading = screen
        .lines()
        .find(|line| line.contains("NAME"))
        .expect("a column heading row");
    let start = column_of(heading, "STATUS").expect("STATUS");
    // The detail pane sits to the right and names the selected package too, so
    // rows are matched within the tree pane's own share of each line, which ends
    // at the pane's right border.
    let pane = |line: &str| -> String {
        line.chars()
            .skip(1)
            .take_while(|c| *c != '\u{2502}')
            .collect()
    };
    let row = screen
        .lines()
        .map(pane)
        .find(|line| line.contains(package))
        .unwrap_or_else(|| panic!("a tree row for {package}: {screen}"));
    // `pane` dropped the left border, so the heading's own offset drops with it.
    row.chars()
        .skip(start - 1)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Select the `serde` row of [`version_less_project`].
fn on_the_version_less_dependency() -> App {
    let mut app = App::new(vec![version_less_project()]);
    app.apply(Action::Move(1)); // the `app` root
    app.apply(Action::Expand);
    app.apply(Action::Move(1)); // `serde`
    app
}

#[test]
fn a_dependency_with_no_known_version_says_unknown() {
    // The status column is where the tree makes its claim about a package. A
    // blank one reads as "nothing to report"; the truth is that we never learned
    // what version is declared, and the row has to say so.
    let mut app = on_the_version_less_dependency();
    assert_eq!(app.selected().map(|r| r.name.as_str()), Some("serde"));
    let screen = render(&mut app);
    assert_eq!(
        status_cell_of(&screen, "serde"),
        "unknown",
        "the status column must report the version as unknown: {screen}"
    );
}

#[test]
fn a_dependency_with_no_known_version_is_never_looked_up() {
    // Every answer a registry gives is about a particular version. With none to
    // ask about, there is no lookup to make and nothing to report from one.
    let app = on_the_version_less_dependency();
    assert_eq!(
        app.selected_key(),
        None,
        "a package with no version is not a lookup"
    );
}

#[test]
fn a_freshness_verdict_never_attaches_to_a_version_we_did_not_read() {
    // The bug this guards: an unread version was carried as `""`, which
    // `check_version` treats as "no locked version" and answers `UpToDate` for —
    // so the tree showed a green `ok` beside a package it knew nothing about.
    // Facts stored against the empty version are forced in here to prove the row
    // cannot be driven by them, whatever put them in the store.
    let mut app = App::new(vec![version_less_project()]);
    app.set_data(
        key(Ecosystem::Rust, "serde", "", Some(CRATES_IO)),
        PackageData::Ready(Box::new(PackageFacts {
            latest: Some("2.0.0".to_owned()),
            status: Some(DependencyStatus::UpToDate),
            ..PackageFacts::default()
        })),
    );
    app.apply(Action::Move(1));
    app.apply(Action::Expand);
    app.apply(Action::Move(1));

    let screen = render(&mut app);
    assert_eq!(
        status_cell_of(&screen, "serde"),
        "unknown",
        "no freshness verdict may be claimed for an unread version: {screen}"
    );
    assert!(
        !screen.contains("2.0.0"),
        "nor a latest version to compare it against: {screen}"
    );
}

/// The same shape, but with the empty string where a version would be — what a
/// hand-edited or generator-produced lockfile carries. `Some("")` is not a
/// version, and the graph must not let it pose as one.
fn empty_version_project() -> Project {
    let packages = vec![
        LockedPackage::new(
            "app".into(),
            Some(String::new()),
            None,
            vec!["serde".into()],
        ),
        LockedPackage::new(
            "serde".into(),
            Some(String::new()),
            Some(CRATES_IO.into()),
            Vec::new(),
        ),
    ];
    let resolved = ResolvedLockfile::from_packages(packages);
    let names = std::iter::once("app".to_owned()).collect();
    Project {
        manifest: PathBuf::from("Cargo.toml"),
        label: "Cargo.toml".to_owned(),
        ecosystem: Ecosystem::Rust,
        graph: DependencyGraph::from_resolved(&resolved, &names, &["app".to_owned()]),
        source: GraphSource::Lockfile,
        nested_roots: BTreeMap::new(),
    }
}

#[test]
fn an_empty_version_string_is_treated_as_no_version_at_all_not_as_up_to_date() {
    // Issue #96's exact symptom, through the narrower door an `Option` alone
    // leaves open: `Some("")` fails `Version::parse`, so the checker falls back
    // to the latest compatible release under a `*` constraint and answers
    // `UpToDate` — a green verdict about a version nobody ever read. The empty
    // string is normalized away at the parse boundary, so the row reports
    // `unknown` and no lookup is ever spawned for it.
    let mut app = App::new(vec![empty_version_project()]);
    app.apply(Action::Move(1)); // the `app` root
    app.apply(Action::Expand);
    app.apply(Action::Move(1)); // `serde`

    assert_eq!(app.selected().map(|r| r.name.as_str()), Some("serde"));
    assert_eq!(
        app.selected().and_then(|r| r.version.clone()),
        None,
        "an empty version reaches the row as no version at all"
    );
    assert_eq!(
        app.selected_key(),
        None,
        "and so is never looked up against a registry"
    );

    let screen = render(&mut app);
    assert_eq!(
        status_cell_of(&screen, "serde"),
        "unknown",
        "an empty version must never read as a freshness verdict: {screen}"
    );
}

/// `app` is a member; `app-fuzz` is a workspace crate too, but a nested root at
/// `fuzz` governs it.
fn nested_project() -> Project {
    let packages = vec![
        LockedPackage::new("app".into(), Some("1.0.0".into()), None, Vec::new()),
        LockedPackage::new("app-fuzz".into(), Some("0.0.0".into()), None, Vec::new()),
    ];
    let resolved = ResolvedLockfile::from_packages(packages);
    let names = ["app".to_owned(), "app-fuzz".to_owned()]
        .into_iter()
        .collect();
    let graph = DependencyGraph::from_resolved(
        &resolved,
        &names,
        &["app".to_owned(), "app-fuzz".to_owned()],
    );
    let fuzz = graph
        .nodes()
        .iter()
        .position(|n| n.name == "app-fuzz")
        .expect("app-fuzz");
    Project {
        manifest: PathBuf::from("Cargo.toml"),
        label: "Cargo.toml".to_owned(),
        ecosystem: Ecosystem::Rust,
        graph,
        source: GraphSource::Manifests,
        nested_roots: BTreeMap::from([(fuzz, PathBuf::from("fuzz"))]),
    }
}

#[test]
fn a_nested_workspaces_crate_is_not_presented_as_a_member() {
    let mut app = App::new(vec![nested_project()]);
    let screen = render(&mut app);
    assert_eq!(status_cell_of(&screen, "app-fuzz"), "nested", "{screen}");
    assert_eq!(
        status_cell_of(&screen, "app "),
        "workspace",
        "a governed member keeps its tag: {screen}"
    );

    app.apply(Action::Move(2)); // `app-fuzz`
    let screen = render(&mut app);
    assert!(
        screen.contains("nested workspace at fuzz"),
        "the detail pane names the root that governs it: {screen}"
    );
    assert!(
        !screen.contains("member of this workspace"),
        "and does not call it a member of this one: {screen}"
    );
}

#[test]
fn every_notice_can_be_read_in_full() {
    let mut app = App::new(vec![project(GraphSource::Manifests)]);
    // Wider than the screen, with a word that is too, and more of them than it is tall.
    let long = "d".repeat(150);
    app.notices = (0..40)
        .map(|i| format!("n{i}: {long} was not read, end{i}."))
        .collect();
    app.apply(Action::Move(1));

    let status = render(&mut app).lines().last().expect("a row").to_owned();
    assert!(status.contains("40 notices — press w to read"), "{status}");

    app.apply(Action::ToggleNotices);
    let mut seen = String::new();
    for _ in 0..200 {
        seen.push_str(&render(&mut app));
        app.apply(Action::Move(1));
    }
    for i in 0..40 {
        assert!(seen.contains(&format!("n{i}: ")), "the start of {i}");
        assert!(seen.contains(&format!("end{i}.")), "the end of {i}");
    }

    // Scrolling stops at the last line rather than running off it.
    app.apply(Action::JumpTo(dependable_tui::app::End::Bottom));
    let screen = render(&mut app);
    assert!(screen.contains("end39."), "{screen}");
    app.apply(Action::Move(-1));
    assert_ne!(render(&mut app), screen);

    for (w, h) in [(1, 1), (4, 3), (20, 5)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        terminal
            .draw(|frame| {
                ui::draw(frame, &mut app);
            })
            .unwrap_or_else(|e| panic!("{w}x{h} failed: {e}"));
    }
}

#[test]
fn an_escape_in_a_notice_or_a_name_does_not_reach_the_screen() {
    let mut hostile = project(GraphSource::Lockfile);
    hostile.label = "a\u{1b}]52;c;eA==\u{7}\u{9b}b".to_owned();
    let mut app = App::new(vec![hostile]);
    app.notices = vec!["\u{1b}[2J x \u{9b}2J\u{7}".to_owned()];
    for _ in 0..2 {
        let screen = render(&mut app);
        assert!(
            !screen.contains(|c: char| c.is_control() && c != '\n'),
            "{screen:?}"
        );
        app.apply(Action::ToggleNotices);
    }
}
