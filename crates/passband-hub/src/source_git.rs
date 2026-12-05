// SPDX-License-Identifier: AGPL-3.0-only

//! `GET /source.git`: corresponding source for AGPLv3 §13 (RFC 003 §5).
//!
//! The Hub serves a bare Git mirror over Git's read-only "dumb" HTTP
//! protocol, so `git clone https://hub.example/source.git` works with no Git
//! code on the server. The mirror is verified at startup: its `HEAD` must
//! resolve to the exact commit this binary was built from, or the Hub refuses
//! to start serving it.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum SourceMirrorError {
    #[error("source mirror I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("source mirror HEAD is {found}, but this Hub was built from {expected}")]
    WrongCommit { expected: String, found: String },
    #[error("source mirror is not a bare repository prepared for dumb HTTP: {0}")]
    NotPrepared(&'static str),
    #[error("this Hub was built without a known commit")]
    UnknownBuild,
}

/// A verified bare mirror of the build commit.
#[derive(Debug, Clone)]
pub struct SourceMirror {
    root: PathBuf,
}

impl SourceMirror {
    /// Opens `root` (a bare repo after `git update-server-info`) and checks
    /// that its `HEAD` is `build_commit`.
    pub fn open(root: impl Into<PathBuf>, build_commit: &str) -> Result<Self, SourceMirrorError> {
        // Pin the real directory once; every read must stay under it.
        let root = std::fs::canonicalize(root.into())?;
        if build_commit.len() != 40 || !build_commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SourceMirrorError::UnknownBuild);
        }
        for required in ["HEAD", "info/refs", "objects"] {
            if !root.join(required).exists() {
                return Err(SourceMirrorError::NotPrepared(
                    "missing HEAD, info/refs or objects",
                ));
            }
        }
        // Dumb HTTP walks the full parent chain and ignores `shallow`, so a
        // shallow mirror serves a repo nobody can clone.
        if root.join("shallow").exists() {
            return Err(SourceMirrorError::NotPrepared(
                "shallow repository: dumb-HTTP clones need full history",
            ));
        }
        let found = resolve_head(&root)?;
        if !found.eq_ignore_ascii_case(build_commit) {
            return Err(SourceMirrorError::WrongCommit {
                expected: build_commit.to_owned(),
                found,
            });
        }
        Ok(Self { root })
    }

    /// Reads one file of the mirror for a dumb-HTTP request path (the part
    /// after `/source.git/`). Anything outside the repository, or not a
    /// plain path, is `None`.
    pub fn read(&self, request_path: &str) -> Option<Vec<u8>> {
        let rel = Path::new(request_path);
        if request_path.is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, Component::Normal(part) if !part.to_string_lossy().starts_with('.')))
        {
            return None;
        }
        let allowed = request_path == "HEAD"
            || request_path == "info/refs"
            || request_path == "packed-refs"
            || request_path.starts_with("objects/")
            || request_path.starts_with("refs/");
        if !allowed {
            return None;
        }
        // Refuse symlinks anywhere on the path, then re-check the resolved
        // location: an entry inside the mirror must not expose a file outside.
        let mut walk = self.root.clone();
        for part in rel.components() {
            walk.push(part);
            if std::fs::symlink_metadata(&walk)
                .ok()?
                .file_type()
                .is_symlink()
            {
                return None;
            }
        }
        let resolved = std::fs::canonicalize(&walk).ok()?;
        if !resolved.starts_with(&self.root) || !resolved.is_file() {
            return None;
        }
        std::fs::read(resolved).ok()
    }
}

fn resolve_head(root: &Path) -> Result<String, SourceMirrorError> {
    let head = std::fs::read_to_string(root.join("HEAD"))?;
    let head = head.trim();
    let Some(reference) = head.strip_prefix("ref: ") else {
        return Ok(head.to_owned());
    };
    if reference.contains("..") || !reference.starts_with("refs/") {
        return Err(SourceMirrorError::NotPrepared("HEAD points outside refs/"));
    }
    if let Ok(loose) = std::fs::read_to_string(root.join(reference)) {
        return Ok(loose.trim().to_owned());
    }
    let packed = std::fs::read_to_string(root.join("packed-refs"))?;
    packed
        .lines()
        .filter(|line| !line.starts_with('#') && !line.starts_with('^'))
        .find_map(|line| {
            let (sha, name) = line.split_once(' ')?;
            (name == reference).then(|| sha.to_owned())
        })
        .ok_or(SourceMirrorError::NotPrepared("HEAD ref not found"))
}
