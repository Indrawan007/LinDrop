use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::protocol::{CompressionMode, FileManifestItem};

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("I/O error scanning path: {0}")]
    Io(#[from] io::Error),
    #[error("unsafe relative path rejected (path traversal attempt): {0}")]
    UnsafeRelativePath(String),
    #[error("no transferable regular files found in input paths")]
    EmptySelection,
}

/// Extensions that are already compressed; compressing them again wastes CPU & battery
/// for near-zero size reduction.
const INCOMPRESSIBLE_EXTENSIONS: &[&str] = &[
    "mp4", "mkv", "webm", "mov", "avi", "mp3", "aac", "ogg", "opus", "flac", "jpg", "jpeg", "png",
    "webp", "avif", "heic", "gif", "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "apk",
    "aab", "flatpak", "appimage", "deb", "rpm", "pdf", "iso",
];

/// Determines whether on-the-fly LZ4 compression should be enabled for `path`.
pub fn select_compression_mode(path: &Path, size_bytes: u64) -> CompressionMode {
    // Tiny files (< 4 KiB) don't benefit from framing overhead.
    if size_bytes < 4096 {
        return CompressionMode::None;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if INCOMPRESSIBLE_EXTENSIONS.binary_search(&lower.as_str()).is_ok()
            || INCOMPRESSIBLE_EXTENSIONS.contains(&lower.as_str())
        {
            return CompressionMode::None;
        }
    }
    CompressionMode::Lz4
}

/// Sanitizes an incoming `rel_path` from a remote peer so it can never escape `download_dir`
/// via `..`, root prefixes, or null bytes.
pub fn sanitize_relative_path(rel_path: &str) -> Result<PathBuf, ManifestError> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(ManifestError::UnsafeRelativePath(rel_path.to_string()));
    }
    let candidate = Path::new(rel_path);
    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ManifestError::UnsafeRelativePath(rel_path.to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ManifestError::UnsafeRelativePath(rel_path.to_string()));
    }
    Ok(clean)
}

#[derive(Debug, Clone)]
pub struct LocalSourceFile {
    pub manifest: FileManifestItem,
    pub local_path: PathBuf,
}

/// Builds a streaming manifest from files and directories WITHOUT creating any temporary `.zip`
/// archive on disk (`0 bytes` extra disk usage).
pub fn build_zero_temp_manifest(paths: &[PathBuf]) -> Result<(Vec<LocalSourceFile>, u64), ManifestError> {
    let mut items = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut next_id: u32 = 0;

    for root in paths {
        let meta = fs::symlink_metadata(root)?;
        if meta.is_file() {
            let file_name = root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unnamed.bin")
                .to_string();
            let size = meta.len();
            items.push(LocalSourceFile {
                manifest: FileManifestItem {
                    file_id: next_id,
                    rel_path: file_name,
                    size,
                    compression: select_compression_mode(root, size),
                    blake3: None,
                },
                local_path: root.clone(),
            });
            total_bytes = total_bytes.saturating_add(size);
            next_id += 1;
        } else if meta.is_dir() {
            let base_parent = root.parent().unwrap_or_else(|| Path::new(""));
            walk_dir_non_symlink(root, base_parent, &mut next_id, &mut total_bytes, &mut items)?;
        }
    }

    if items.is_empty() {
        return Err(ManifestError::EmptySelection);
    }

    Ok((items, total_bytes))
}

fn walk_dir_non_symlink(
    dir: &Path,
    base_parent: &Path,
    next_id: &mut u32,
    total_bytes: &mut u64,
    out: &mut Vec<LocalSourceFile>,
) -> Result<(), ManifestError> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        // Skip symlinks to prevent accidental infinite recursion or unintended host file leaks.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir_non_symlink(&path, base_parent, next_id, total_bytes, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base_parent)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let size = meta.len();
            out.push(LocalSourceFile {
                manifest: FileManifestItem {
                    file_id: *next_id,
                    rel_path: rel,
                    size,
                    compression: select_compression_mode(&path, size),
                    blake3: None,
                },
                local_path: path,
            });
            *total_bytes = total_bytes.saturating_add(size);
            *next_id += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_paths() {
        assert!(sanitize_relative_path("../etc/passwd").is_err());
        assert!(sanitize_relative_path("/etc/shadow").is_err());
        assert!(sanitize_relative_path("photos/../../secret").is_err());
        assert_eq!(
            sanitize_relative_path("DCIM/Camera/IMG_01.jpg").unwrap(),
            PathBuf::from("DCIM/Camera/IMG_01.jpg")
        );
    }

    #[test]
    fn skips_compression_for_media_and_archives() {
        assert_eq!(
            select_compression_mode(Path::new("video.mp4"), 50_000_000),
            CompressionMode::None
        );
        assert_eq!(
            select_compression_mode(Path::new("app-release.apk"), 12_000_000),
            CompressionMode::None
        );
        assert_eq!(
            select_compression_mode(Path::new("server.log"), 5_000_000),
            CompressionMode::Lz4
        );
    }
}
