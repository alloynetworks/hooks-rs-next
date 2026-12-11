//! Collects the example hooks into the list of templates the web interface
//! offers: `(group, name, source)` for every `.rs` file under
//! `hooks/examples`.

use std::path::{Path, PathBuf};
use std::{env, fs};

/// Ports of the templates of the Xahau Hooks Builder.
const BUILDER: &[&str] = &[
    "starter",
    "firewall",
    "blacklist",
    "carbon",
    "notary",
    "peggy",
];

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("hooks/examples")
        .map(|e| e.expect("entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../hooks/examples");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    collect(&root, &mut files);

    let mut rows = Vec::new();
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
        let relative = file.strip_prefix(&root).unwrap();
        let name = file.file_stem().unwrap().to_string_lossy().to_string();
        let folders: Vec<String> = relative
            .parent()
            .map(|p| {
                p.iter()
                    .map(|c| c.to_string_lossy().replace('_', " "))
                    .collect()
            })
            .unwrap_or_default();
        let (order, group) = match folders.split_first() {
            None if BUILDER.contains(&name.as_str()) => (1, "Hooks Builder templates".to_string()),
            None => (0, "API examples".to_string()),
            Some((first, rest)) if first == "xahauhooks101" => {
                (2, format!("XahauHooks101: {}", rest.join(", ")))
            }
            Some(_) => (3, folders.join(", ")),
        };
        rows.push((order, group, name, file.canonicalize().unwrap()));
    }
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

    let mut code = String::from("&[\n");
    for (_, group, name, path) in &rows {
        code.push_str(&format!(
            "    ({group:?}, {name:?}, include_str!({:?})),\n",
            path.display().to_string()
        ));
    }
    code.push_str("]\n");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("templates.rs");
    fs::write(out, code).unwrap();
}
