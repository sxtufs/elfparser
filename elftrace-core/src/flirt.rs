//! FLIRT signature matching: name functions from a signature database.
//!
//! The masked-prefix fingerprint in [`crate::signatures`] compares a function
//! against a reference image that still has symbols. That only answers for a
//! build of the same source: on an AArch64 library most functions open with the
//! same `stp x29, x30, [sp, #-N]!; mov x29, sp; …` prologue, and masking the
//! stack offsets makes those prefixes identical, so the uniqueness rule leaves
//! most functions unnamed.
//!
//! A FLIRT signature is the other half of the problem. It is a byte pattern
//! with wildcards where the linker fills in an address, a CRC16 over the bytes
//! that follow, and optional tail/footer bytes. It was made from one build of a
//! library and is meant to name functions in a *different* build of it — the
//! case a reference image cannot cover.
//!
//! Parsing and matching come from `lancelot-flirt` (the `.sig` and `.pat`
//! formats, the wildcard walk, the CRC16). This module is the adapter: it
//! slices each candidate function out of the image, asks the set, and turns a
//! hit into a rename only when exactly one name matched — two signatures that
//! agree on the bytes but not on the name leave the function alone.

use crate::elf_parser::ElfContext;
use crate::signatures::{is_unnamed, Match};
use lancelot_flirt::{parse, FlirtSignatureSet};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Most candidate functions one call will try, so a large binary cannot make
/// the match walk unbounded.
pub const MAX_CANDIDATES: usize = 40_000;
/// Longest function body handed to the matcher. A signature never looks past
/// its own length (a few dozen bytes), so a 16 KiB slice covers any pattern and
/// keeps the per-function allocation small.
const MAX_FUNCTION_BYTES: usize = 0x4000;
/// A signature needs at least this many bytes of function to match anything.
const MIN_FUNCTION_BYTES: usize = 8;

/// One loaded signature database: every `.sig`/`.pat` file asked for, merged
/// into one set.
pub struct FlirtDatabase {
    set: FlirtSignatureSet,
    files: Vec<String>,
    signatures: usize,
}

impl FlirtDatabase {
    /// Parse one `.sig` (IDA `IDASGN`) or `.pat` file.
    pub fn load(bytes: &[u8], label: &str) -> Result<Self, String> {
        let sigs =
            parse(bytes).map_err(|e| format!("'{label}' is not a FLIRT signature file: {e}"))?;
        if sigs.is_empty() {
            return Err(format!("'{label}' holds no signatures"));
        }
        let signatures = sigs.len();
        Ok(Self {
            set: FlirtSignatureSet::with_signatures(sigs),
            files: vec![label.to_string()],
            signatures,
        })
    }

    /// Load a `.sig`/`.pat` file, or every `.sig`/`.pat` in a directory.
    ///
    /// A directory is how a signature database is shipped: one file per
    /// library and version, all of which are tried against the target.
    pub fn load_path(path: &str) -> Result<Self, String> {
        let root = Path::new(path);
        let entries = if root.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(root)
                .map_err(|e| format!("cannot read '{path}': {e}"))?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|entry| {
                    entry
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            ext.eq_ignore_ascii_case("sig") || ext.eq_ignore_ascii_case("pat")
                        })
                })
                .collect();
            found.sort();
            if found.is_empty() {
                return Err(format!("no .sig or .pat files in '{path}'"));
            }
            found
        } else {
            vec![root.to_path_buf()]
        };

        let mut sigs = Vec::new();
        let mut files = Vec::new();
        for entry in entries {
            let label = entry.display().to_string();
            let bytes = std::fs::read(&entry).map_err(|e| format!("cannot read '{label}': {e}"))?;
            let parsed = parse(&bytes)
                .map_err(|e| format!("'{label}' is not a FLIRT signature file: {e}"))?;
            sigs.extend(parsed);
            files.push(label);
        }
        if sigs.is_empty() {
            return Err(format!("no signatures found under '{path}'"));
        }
        let signatures = sigs.len();
        Ok(Self {
            set: FlirtSignatureSet::with_signatures(sigs),
            files,
            signatures,
        })
    }

    /// How many signatures the database holds.
    pub fn len(&self) -> usize {
        self.signatures
    }

    pub fn is_empty(&self) -> bool {
        self.signatures == 0
    }

    /// The files this database was loaded from.
    pub fn files(&self) -> &[String] {
        &self.files
    }
}

/// What one pass over a target found.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlirtReport {
    /// Functions that were tried (unnamed, with bytes to match).
    pub considered: usize,
    /// Functions a signature named — including ones whose current name already
    /// agreed with the signature.
    pub matched: usize,
    /// Functions whose name actually changed; only set when `apply` was set.
    pub renamed: usize,
    /// Signatures in the database.
    pub signatures: usize,
    pub matches: Vec<Match>,
    /// Set when there was nothing to match, so the caller knows to run
    /// discovery first rather than reading `0` as "the database knows none".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Name every unnamed function in `ctx` that exactly one signature names.
///
/// With `apply`, the names are installed in the symbol table; without it the
/// report is the same and the image is untouched.
pub fn identify(ctx: &mut ElfContext, db: &FlirtDatabase, apply: bool) -> FlirtReport {
    identify_with(ctx, db, apply, false)
}

/// Like [`identify`], but `all` also re-examines functions that already have a
/// name. Use it to check a database against a library that still has symbols,
/// or to find a function whose current name disagrees with the signature.
pub fn identify_with(
    ctx: &mut ElfContext,
    db: &FlirtDatabase,
    apply: bool,
    all: bool,
) -> FlirtReport {
    // Sorted starts, so a function with no recorded size can be bounded by the
    // next function rather than by a blind scan.
    let mut starts: Vec<u64> = ctx.syms_map.keys().map(|address| address & !1).collect();
    starts.sort_unstable();

    let candidates: Vec<(u64, String, usize)> = ctx
        .syms_map
        .iter()
        .filter(|(_, sym)| all || is_unnamed(&sym.sym))
        .take(MAX_CANDIDATES)
        .map(|(address, sym)| {
            let start = address & !1;
            let mut len = sym.size as usize;
            if len == 0 {
                // No size recorded: stop at the next function start.
                let next = starts.partition_point(|&other| other <= start);
                len = starts
                    .get(next)
                    .map(|&other| other.saturating_sub(start) as usize)
                    .unwrap_or(0);
            }
            (start, sym.sym.clone(), len)
        })
        .collect();

    let mut report = FlirtReport {
        considered: candidates.len(),
        signatures: db.len(),
        ..Default::default()
    };
    if candidates.is_empty() {
        report.note = Some(if all {
            "no functions in the symbol table".to_string()
        } else {
            "no sub_* functions: run discover_functions first, or pass all=true to match named functions too"
                .to_string()
        });
        return report;
    }

    let mut renames: Vec<(u64, String)> = Vec::new();
    for (address, from, len) in candidates {
        if len < MIN_FUNCTION_BYTES {
            continue;
        }
        let Some(offset) = ctx.vaddr_to_offset(address) else {
            continue;
        };
        let offset = offset as usize;
        let len = len.min(MAX_FUNCTION_BYTES);
        let Some(end) = offset.checked_add(len) else {
            continue;
        };
        if end > ctx.raw.len() {
            continue;
        }
        let hits = db.set.r#match(&ctx.raw[offset..end]);
        let mut names: Vec<&str> = hits.iter().filter_map(|sig| sig.get_name()).collect();
        names.sort_unstable();
        names.dedup();
        // Two names on the same bytes cannot be told apart by the signature
        // alone, so the function keeps the name it has.
        if names.len() != 1 {
            continue;
        }
        let name = names[0];
        if name.is_empty() {
            continue;
        }
        // A signature that agrees with the name the function already has is a
        // confirmation, not a rename: it is reported, and `all` is how a
        // database gets checked against a library that still has symbols.
        report.matches.push(Match {
            address,
            from: from.clone(),
            to: name.to_string(),
        });
        if name != from {
            renames.push((address, name.to_string()));
        }
    }
    report.matched = report.matches.len();
    if apply {
        for (address, name) in &renames {
            ctx.rename_function(*address, name);
        }
        report.renamed = renames.len();
    }
    report
}
