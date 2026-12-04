//! Whole-package DEX cross-references: who calls a method, which methods load
//! a string literal, who reads or writes a field, which methods touch a type.
//!
//! droidsaw-dex builds every relation in one pass over the bytecode
//! (`droidsaw_dex::xrefs::Xrefs`), so the cost is one index build per call —
//! about 0.5 s and 270 MB on a 32k-method package — and then a lookup. A
//! package past the caps is indexed partially and says so in `skipped`, and a
//! cut result reports `truncated` rather than looking complete.
//!
//! This is static text/code evidence, not data flow: "method A loads literal
//! L" says the instruction is there, not that the value reaches a sink.

use crate::apk::{self, Package};
use droidsaw_dex::parser::DexFile;
use droidsaw_dex::xrefs::{FieldKey, MethodKey, Xrefs};

/// DEX files opened in one call.
pub const MAX_DEX_FILES: usize = 64;
/// A single DEX above this is left out of the index.
pub const MAX_DEX_BYTES: u64 = 64 * 1024 * 1024;
/// Method ids indexed before further files are skipped.
pub const MAX_METHODS: usize = 300_000;
/// Rows a query returns at most, before `limit` can lower it.
pub const MAX_HITS: usize = 2000;

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub class: String,
    pub method: String,
    pub proto: String,
    /// Invocations from the queried method to this one (`callees` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<usize>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    /// What was asked for, exactly as typed.
    pub target: String,
    pub kind: String,
    pub mode: String,
    pub dex_files: usize,
    pub methods_indexed: usize,
    /// Files left out of the index, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Methods that answered the target; 0 means the package has no such
    /// method, field or literal, which is a different answer from "no callers".
    pub matched: usize,
    /// Index keys the target actually matched (overloads, literal prefixes).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched_keys: Vec<String>,
    pub total: usize,
    pub returned: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub hits: Vec<Hit>,
}

pub struct Index {
    xrefs: Xrefs,
    dex_files: usize,
    skipped: Vec<String>,
    methods: usize,
}

impl Index {
    /// Parse every DEX of the package and build the relation maps. A file that
    /// fails to parse, or that would cross a cap, is skipped with its reason.
    pub fn build(package: &Package, bytes: &[u8]) -> Index {
        let mut parsed: Vec<(DexFile, Vec<u8>)> = Vec::new();
        let mut skipped = Vec::new();
        let mut methods = 0usize;
        let mut opened = 0usize;

        for entry in package.entries.iter().filter(|entry| entry.kind == "dex") {
            if opened >= MAX_DEX_FILES {
                skipped.push(format!("{} (file cap {MAX_DEX_FILES})", entry.name));
                continue;
            }
            opened += 1;
            if entry.size > MAX_DEX_BYTES {
                skipped.push(format!(
                    "{} ({} MiB, over the {} MiB per-file cap)",
                    entry.name,
                    entry.size >> 20,
                    MAX_DEX_BYTES >> 20
                ));
                continue;
            }
            let data = match apk::extract(bytes, entry) {
                Ok(data) => data,
                Err(error) => {
                    skipped.push(format!("{} ({error})", entry.name));
                    continue;
                }
            };
            match crate::dex::parse(&data) {
                Ok(dex) => {
                    let count = dex.header.method_ids_size as usize;
                    if methods + count > MAX_METHODS {
                        skipped.push(format!(
                            "{} ({} methods would pass the {MAX_METHODS} cap)",
                            entry.name, count
                        ));
                        continue;
                    }
                    methods += count;
                    parsed.push((dex, data));
                }
                Err(error) => skipped.push(format!("{} ({error})", entry.name)),
            }
        }

        let dexes: Vec<(&DexFile, &[u8])> = parsed
            .iter()
            .map(|(dex, data)| (dex, data.as_slice()))
            .collect();
        let xrefs = Xrefs::from_dexes(&dexes).unwrap_or_default();
        Index {
            xrefs,
            dex_files: parsed.len(),
            skipped,
            methods,
        }
    }

    /// Build from already-parsed DEX files, for callers that hold them.
    pub fn from_dexes(dexes: &[(&DexFile, &[u8])]) -> Index {
        let methods = dexes
            .iter()
            .map(|(dex, _)| dex.header.method_ids_size as usize)
            .sum();
        Index {
            xrefs: Xrefs::from_dexes(dexes).unwrap_or_default(),
            dex_files: dexes.len(),
            skipped: Vec::new(),
            methods,
        }
    }

    /// Query the index. `kind` is `method`, `string`, `type` or `field`;
    /// `mode` is `callers`/`callees` (method), `loads` (string), `refs`
    /// (type) or `readers`/`writers` (field).
    pub fn query(
        &self,
        kind: &str,
        target: &str,
        class: &str,
        mode: &str,
        limit: usize,
    ) -> Result<Report, String> {
        let target = target.trim();
        if target.is_empty() {
            return Err("target is empty".to_string());
        }
        let kind = if kind.trim().is_empty() {
            "method"
        } else {
            kind.trim()
        };
        let limit = limit.clamp(1, MAX_HITS);
        let (mode, collect) = match kind {
            "method" => {
                let mode = if mode.trim().is_empty() {
                    "callers"
                } else {
                    mode.trim()
                };
                match mode {
                    "callers" | "callees" => (mode, true),
                    other => return Err(format!("mode '{other}' is not callers or callees")),
                }
            }
            "string" => {
                let mode = if mode.trim().is_empty() {
                    "loads"
                } else {
                    mode.trim()
                };
                if mode != "loads" {
                    return Err(format!("mode '{mode}' is not loads"));
                }
                (mode, true)
            }
            "type" => {
                let mode = if mode.trim().is_empty() {
                    "refs"
                } else {
                    mode.trim()
                };
                if mode != "refs" {
                    return Err(format!("mode '{mode}' is not refs"));
                }
                (mode, true)
            }
            "field" => {
                let mode = if mode.trim().is_empty() {
                    "readers"
                } else {
                    mode.trim()
                };
                match mode {
                    "readers" | "writers" => (mode, true),
                    other => return Err(format!("mode '{other}' is not readers or writers")),
                }
            }
            other => {
                return Err(format!(
                    "kind '{other}' is not method, string, type or field"
                ))
            }
        };
        let _ = collect;

        let class = normalize_class(class);
        let mut report = Report {
            target: target.to_string(),
            kind: kind.to_string(),
            mode: mode.to_string(),
            dex_files: self.dex_files,
            methods_indexed: self.methods,
            skipped: self.skipped.clone(),
            matched: 0,
            matched_keys: Vec::new(),
            total: 0,
            returned: 0,
            truncated: false,
            note: None,
            hits: Vec::new(),
        };

        match kind {
            "method" if mode == "callers" => {
                self.method_callers(target, class.as_deref(), &mut report)
            }
            "method" => self.method_callees(target, class.as_deref(), &mut report),
            "string" => self.string_loads(target, &mut report),
            "type" => self.type_refs(target, class.as_deref(), &mut report),
            "field" if mode == "readers" => {
                self.field_access(target, class.as_deref(), true, &mut report)
            }
            "field" => self.field_access(target, class.as_deref(), false, &mut report),
            _ => unreachable!("mode was validated above"),
        }

        report.hits.sort();
        report.hits.dedup();
        report.total = report.hits.len();
        report.truncated = report.total > limit;
        report.hits.truncate(limit);
        report.returned = report.hits.len();
        if report.matched == 0 && report.note.is_none() {
            report.note = Some(format!(
                "no {} named '{}' among {} indexed methods",
                kind, report.target, report.methods_indexed
            ));
        }
        Ok(report)
    }

    fn method_callers(&self, name: &str, class: Option<&str>, report: &mut Report) {
        for (callee, callers) in &self.xrefs.callers_of {
            if !method_matches(callee, name, class) {
                continue;
            }
            report.matched += 1;
            report.matched_keys.push(method_key(callee));
            report.hits.extend(callers.iter().map(hit_of));
        }
    }

    fn method_callees(&self, name: &str, class: Option<&str>, report: &mut Report) {
        for (caller, callees) in &self.xrefs.method_to_callees {
            if !method_matches(caller, name, class) {
                continue;
            }
            report.matched += 1;
            report.matched_keys.push(method_key(caller));
            let sites = self.xrefs.method_to_callsites.get(caller);
            for callee in callees {
                let mut hit = hit_of(callee);
                hit.calls = sites.map(|sites| {
                    sites
                        .iter()
                        .filter(|site| same_method(&site.callee, callee))
                        .count()
                });
                report.hits.push(hit);
            }
        }
    }

    fn string_loads(&self, text: &str, report: &mut Report) {
        let mut keys: Vec<&String> = self
            .xrefs
            .string_to_methods
            .keys()
            .filter(|key| key.as_str() == text)
            .collect();
        if keys.is_empty() {
            // A URL or template the app builds is rarely stored whole: fall
            // back to literals that start with what was typed.
            keys = self
                .xrefs
                .string_to_methods
                .keys()
                .filter(|key| key.starts_with(text) && key.len() <= text.len() + 256)
                .take(8)
                .collect();
        }
        for key in keys {
            if let Some(methods) = self.xrefs.string_to_methods.get(key.as_str()) {
                report.matched += methods.len();
                report.matched_keys.push(key.clone());
                report.hits.extend(methods.iter().map(hit_of));
            }
        }
    }

    fn type_refs(&self, descriptor: &str, class: Option<&str>, report: &mut Report) {
        let wanted = normalize_descriptor(descriptor, class);
        let mut keys: Vec<&String> = self
            .xrefs
            .type_xrefs
            .keys()
            .filter(|key| key.as_str() == wanted)
            .collect();
        if keys.is_empty() && !wanted.starts_with('[') {
            let simple = simple_name(&wanted);
            keys = self
                .xrefs
                .type_xrefs
                .keys()
                .filter(|key| !key.starts_with('[') && simple_name(key) == simple)
                .take(8)
                .collect();
        }
        for key in keys {
            if let Some(methods) = self.xrefs.type_xrefs.get(key.as_str()) {
                report.matched += methods.len();
                report.matched_keys.push(key.clone());
                report.hits.extend(methods.iter().map(hit_of));
            }
        }
    }

    fn field_access(&self, name: &str, class: Option<&str>, readers: bool, report: &mut Report) {
        let map = if readers {
            &self.xrefs.field_readers
        } else {
            &self.xrefs.field_writers
        };
        for (field, methods) in map {
            if field.name.as_ref() != name {
                continue;
            }
            if let Some(class) = class {
                if field.class.as_ref() != class {
                    continue;
                }
            }
            report.matched += 1;
            report
                .matched_keys
                .push(format!("{}->{}", field.class, field.name));
            report.hits.extend(methods.iter().map(hit_of));
        }
    }
}

/// Query a package directly: build the index, answer, drop it. A caller that
/// asks several questions should build one [`Index`] instead.
pub fn query(
    package: &Package,
    bytes: &[u8],
    kind: &str,
    target: &str,
    class: &str,
    mode: &str,
    limit: usize,
) -> Result<Report, String> {
    Index::build(package, bytes).query(kind, target, class, mode, limit)
}

fn hit_of(method: &MethodKey) -> Hit {
    Hit {
        class: method.class.to_string(),
        method: method.name.to_string(),
        proto: method.proto.to_string(),
        calls: None,
    }
}

fn method_key(method: &MethodKey) -> String {
    format!("{}->{}{}", method.class, method.name, method.proto)
}

fn same_method(a: &MethodKey, b: &MethodKey) -> bool {
    a.class == b.class && a.name == b.name && a.proto == b.proto
}

fn method_matches(method: &MethodKey, name: &str, class: Option<&str>) -> bool {
    if method.name.as_ref() != name {
        return false;
    }
    match class {
        Some(class) => method.class.as_ref() == class,
        None => true,
    }
}

/// `com.foo.Bar` and `Lcom/foo/Bar;` both become the descriptor; anything
/// already shaped like one is left alone.
pub fn normalize_class(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    if input.starts_with('L') && input.ends_with(';') {
        return Some(input.to_string());
    }
    if input.starts_with('[') {
        return Some(input.to_string());
    }
    Some(format!(
        "L{};",
        input.trim_end_matches(';').replace('.', "/")
    ))
}

fn normalize_descriptor(input: &str, class: Option<&str>) -> String {
    match normalize_class(input) {
        Some(descriptor) => descriptor,
        None => class.map(str::to_string).unwrap_or_default(),
    }
}

fn simple_name(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .rsplit('/')
        .next()
        .unwrap_or(descriptor)
        .to_string()
}

#[allow(dead_code)]
fn field_key(field: &FieldKey) -> String {
    format!("{}->{}:{}", field.class, field.name, field.ty)
}
