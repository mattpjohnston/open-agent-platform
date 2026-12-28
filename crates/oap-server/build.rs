//! Stdlib-only build script embedding `../../web/dist` (excluding `.map` files and symlinks)
//! into `OUT_DIR/embedded_web_dist.rs` so the single static `oap` binary can serve the cockpit
//! directly without relying on the caller's working directory.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let dist_dir = manifest_dir.join("..").join("..").join("web").join("dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());

    let mut assets: Vec<(String, PathBuf)> = Vec::new();
    if dist_dir.is_dir() {
        walk_dist(&dist_dir, &dist_dir, &mut assets);
        assets.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let mut src = String::from("pub(super) const EMBEDDED_WEB_DIST: &[(&str, &[u8])] = &[\n");
    for (rel, full_path) in &assets {
        println!("cargo:rerun-if-changed={}", full_path.display());
        let escaped_rel = rel.escape_default().to_string();
        let canonical = fs::canonicalize(full_path).unwrap_or_else(|_| full_path.clone());
        let escaped_path = canonical.to_string_lossy().escape_default().to_string();
        let _ = writeln!(
            src,
            "    (\"{escaped_rel}\", include_bytes!(\"{escaped_path}\")),"
        );
    }
    src.push_str("];\n");
    let has_index = assets.iter().any(|(rel, _)| rel == "index.html");
    let _ = writeln!(
        src,
        "pub(super) const HAS_EMBEDDED_WEB_DIST: bool = {has_index};"
    );

    let target = out_dir.join("embedded_web_dist.rs");
    let _ = fs::write(target, src);
}

fn walk_dist(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dist(root, &path, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("map") {
            continue;
        }
        if let Ok(rel_path) = path.strip_prefix(root) {
            let rel = rel_path
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect::<Vec<_>>()
                .join("/");
            if !rel.is_empty() {
                out.push((rel, path));
            }
        }
    }
}
