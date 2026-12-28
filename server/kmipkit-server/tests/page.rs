//! What `build.rs` puts in the program, and what stops it.

#[allow(dead_code)]
#[path = "../build.rs"]
mod build;

use std::path::PathBuf;

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("page-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&path).ok();
        std::fs::create_dir_all(path.join("assets")).unwrap();
        std::fs::write(path.join("index.html"), "the page").unwrap();
        Folder(path)
    }

    fn with(self, name: &str) -> Folder {
        std::fs::write(self.0.join(name), "a file").unwrap();
        self
    }

    fn refused(self) -> String {
        build::table(&self.0).unwrap_err()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn the_page_is_a_table_of_its_files() {
    let folder = Folder::new("good")
        .with("icon.svg")
        .with("licenses.md")
        .with("assets/index-B1x-Yz_9.js");
    let table = build::table(&folder.0).unwrap();
    let paths: Vec<_> = table
        .lines()
        .filter_map(|line| line.split('"').nth(1))
        .collect();
    let all = [
        "/assets/index-B1x-Yz_9.js",
        "/icon.svg",
        "/index.html",
        "/licenses.md",
    ];
    assert_eq!(paths, all);
    let hashed = table.lines().filter(|line| line.contains("hashed: true"));
    assert_eq!(hashed.count(), 1);
    for row in [
        r#"path: "/icon.svg", kind: "image/svg+xml", hashed: false"#,
        r#"path: "/licenses.md", kind: "text/plain; charset=utf-8", hashed: false"#,
    ] {
        assert!(table.contains(row), "{table}");
    }
}

#[test]
fn what_the_page_cannot_have_stops_the_build() {
    let empty = Folder::new("empty");
    std::fs::remove_file(empty.0.join("index.html")).unwrap();
    let said = empty.refused();
    assert!(
        said.contains("cd console && npm ci && npm run build"),
        "{said}"
    );
    // Kept by a browser for ever, with nothing that says that it changed.
    for name in [
        "assets/index.js",
        "assets/-B1x2Yz_9.js",
        "assets/index-B1x2.js",
    ] {
        let said = Folder::new("hash").with(name).refused();
        assert!(said.contains("has no hash"), "{name}: {said}");
    }
    for (name, why) in [
        ("notes.docx", "Content-Type"),
        ("noextension", "Content-Type"),
        (".env", "a name"),
        ("a b.js", "a name"),
        ("a\"b.js", "a name"),
    ] {
        let said = Folder::new("name").with(name).refused();
        assert!(said.contains(why), "{name}: {said}");
    }
    // A link would put in the program what is not in the folder.
    let folder = Folder::new("link");
    std::os::unix::fs::symlink("/etc/hostname", folder.0.join("robots.txt")).unwrap();
    assert!(folder.refused().contains("neither a file nor a folder"));
}
