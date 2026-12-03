//! DEX through droidsaw-dex: class index, method counts and the
//! preservation-mode round trip that proves emit is lossless.
//!
//! The round trip is the property ELFTrace relies on before it will ever
//! rewrite a DEX: under [`preservation_config`] an untouched parse must emit
//! the input bytes back exactly.

use droidsaw_dex::emit_dex::{emit_dex_collect, EmitConfig};
use droidsaw_dex::DexFile;

/// The emit switches that keep the input's layout, value widths, map order and
/// header checksums instead of canonicalising them.
pub fn preservation_config() -> EmitConfig {
    EmitConfig {
        preserve_map_list_order: true,
        preserve_encoded_value_width: true,
        preserve_data_section_layout: true,
        preserve_input_checksums: true,
        ..Default::default()
    }
}

/// Identity counts plus whether a lossless re-emit is possible.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DexSummary {
    pub version: Option<String>,
    pub classes: usize,
    pub methods: usize,
    pub strings: usize,
    pub roundtrip_identical: bool,
    /// Bytes that differ when the input cannot be re-emitted exactly.
    pub differing_bytes: Option<usize>,
    pub emit_error: Option<String>,
}

/// One class definition, with the number of methods it declares.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClassInfo {
    pub descriptor: String,
    pub source_file: Option<String>,
    pub methods: usize,
}

pub fn parse(bytes: &[u8]) -> Result<DexFile, String> {
    DexFile::parse(bytes, None).map_err(|error| error.to_string())
}

/// Parse and re-emit under preservation mode, reporting whether the result is
/// byte-identical. A file that cannot be emitted still reports its counts.
pub fn summarize(bytes: &[u8]) -> Result<DexSummary, String> {
    let dex = parse(bytes)?;
    let mut summary = DexSummary {
        version: bytes
            .get(4..7)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::to_string),
        classes: dex.list_classes().len(),
        methods: dex.methods.len(),
        strings: dex.strings.len(),
        roundtrip_identical: false,
        differing_bytes: None,
        emit_error: None,
    };
    match emit_dex_collect(&dex, &preservation_config()) {
        Ok(output) => {
            summary.roundtrip_identical = output.bytes == bytes;
            if !summary.roundtrip_identical {
                summary.differing_bytes = Some(
                    output
                        .bytes
                        .iter()
                        .zip(bytes)
                        .filter(|(a, b)| a != b)
                        .count(),
                );
            }
        }
        Err(error) => summary.emit_error = Some(error.to_string()),
    }
    Ok(summary)
}

/// Every class definition, in `class_defs` order. `filter` is a
/// case-insensitive substring match on the descriptor.
pub fn classes(bytes: &[u8], filter: Option<&str>, limit: usize) -> Result<Vec<ClassInfo>, String> {
    let dex = parse(bytes)?;
    let needle = filter.map(|f| f.to_ascii_lowercase());
    let mut out = Vec::new();
    for class in dex.list_classes() {
        if let Some(needle) = &needle {
            if !class.descriptor.to_ascii_lowercase().contains(needle) {
                continue;
            }
        }
        out.push(ClassInfo {
            methods: dex
                .list_methods(class.class_idx, bytes)
                .map(|methods| methods.len())
                .unwrap_or(0),
            descriptor: class.descriptor,
            source_file: class.source_file,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}
