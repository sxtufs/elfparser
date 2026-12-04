//! Hermes (React Native) bytecode through droidsaw-hermes: bundle index,
//! per-function disassembly, and the round-trip gate that proves emit is
//! lossless for the versions droidsaw can write back.
//!
//! Hermes keeps JavaScript as HBC bytecode inside `assets/index.android.bundle`.
//! A bundle whose round trip is not byte-identical is read-only: ELFTrace
//! disassembles it but will not write it back.

use droidsaw_hermes::decompile::decode::{decode_function, DecodedInst, Operand};
use droidsaw_hermes::decompile::decompile_function;
use droidsaw_hermes::emit::{emit_hbc, emit_hbc_v84, emit_hbc_v98, emit_hbc_v99};
use droidsaw_hermes::parser::HbcFile;

/// First 8 bytes of every HBC file, little-endian.
pub const MAGIC: u64 = 0x1F1903C103BC1FC6;

/// Whether the buffer starts with the HBC magic.
pub fn is_hermes(bytes: &[u8]) -> bool {
    bytes
        .first_chunk::<8>()
        .is_some_and(|magic| u64::from_le_bytes(*magic) == MAGIC)
}

/// Identity counts plus whether a lossless re-emit is possible.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HermesSummary {
    pub version: u32,
    pub functions: u32,
    pub strings: u32,
    /// Functions the parser could not resolve and marks rather than trusts.
    pub unrecognized_functions: u32,
    pub size: usize,
    pub roundtrip_identical: bool,
    /// Bytes that differ when the input cannot be re-emitted exactly.
    pub differing_bytes: Option<usize>,
    pub emit_error: Option<String>,
}

/// One function in a bundle.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FunctionInfo {
    pub index: u32,
    pub name: String,
    pub offset: u32,
    pub size: u32,
    pub params: u32,
    pub unrecognized: bool,
}

pub fn parse(bytes: &[u8]) -> Result<HbcFile<'_>, String> {
    HbcFile::parse(bytes, None).map_err(|error| error.to_string())
}

/// One function's decompiled source, or why it could not be produced.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DecompiledFunction {
    pub index: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Emit under the version's own writer. droidsaw only round-trips the four
/// layouts it was tested against; every other version is read-only.
fn emit(file: &HbcFile<'_>) -> Result<Vec<u8>, String> {
    let result = match file.version {
        84 => emit_hbc_v84(file),
        96 => emit_hbc(file),
        98 => emit_hbc_v98(file),
        99 => emit_hbc_v99(file),
        other => return Err(format!("no writer for HBC v{other}")),
    };
    result.map_err(|error| error.to_string())
}

/// Parse and re-emit, reporting whether the result is byte-identical. A bundle
/// that cannot be emitted still reports its counts.
pub fn summarize(bytes: &[u8]) -> Result<HermesSummary, String> {
    let file = parse(bytes)?;
    let mut summary = HermesSummary {
        version: file.version,
        functions: file.function_count,
        strings: file.string_count,
        unrecognized_functions: file.unrecognized_functions().len() as u32,
        size: bytes.len(),
        roundtrip_identical: false,
        differing_bytes: None,
        emit_error: None,
    };
    match emit(&file) {
        Ok(output) => {
            summary.roundtrip_identical = output == bytes;
            if !summary.roundtrip_identical {
                summary.differing_bytes =
                    Some(output.iter().zip(bytes).filter(|(a, b)| a != b).count());
            }
        }
        Err(error) => summary.emit_error = Some(error),
    }
    Ok(summary)
}

fn function_name(file: &HbcFile<'_>, name_id: u32) -> String {
    file.string_as_str(name_id)
        .ok()
        .flatten()
        .map(|name| name.into_owned())
        .unwrap_or_default()
}

/// The name droidsaw recorded for one function, so decompiled output can be
/// labelled even when only a single index was asked for.
pub fn name_of(bytes: &[u8], id: u32) -> Result<String, String> {
    let file = parse(bytes)?;
    if id >= file.function_count {
        return Err(format!(
            "function {id} is out of range (bundle has {})",
            file.function_count
        ));
    }
    Ok(function_name(&file, file.function_get(id).name_id))
}

/// Every function, in bundle order. `filter` is a case-insensitive substring
/// match on the function name; unnamed functions match only an empty filter.
pub fn functions(
    bytes: &[u8],
    filter: Option<&str>,
    limit: usize,
) -> Result<Vec<FunctionInfo>, String> {
    let file = parse(bytes)?;
    let needle = filter.map(|f| f.to_ascii_lowercase());
    let mut out = Vec::new();
    for index in 0..file.function_count {
        let data = file.function_get(index);
        let name = function_name(&file, data.name_id);
        if let Some(needle) = &needle {
            if !name.to_ascii_lowercase().contains(needle) {
                continue;
            }
        }
        out.push(FunctionInfo {
            index,
            name,
            offset: data.offset,
            size: data.size,
            params: data.param_count,
            unrecognized: file.is_function_unrecognized(index),
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

fn render_operand(operand: &Operand) -> String {
    match operand {
        Operand::Reg(r) => format!("r{r}"),
        Operand::Reg32(r) => format!("r{r}"),
        Operand::UInt(v) => v.to_string(),
        Operand::Int(v) => v.to_string(),
        Operand::Double(v) => format!("{v}"),
        Operand::Addr(v) => format!("{v:+}"),
    }
}

fn render(inst: &DecodedInst) -> String {
    let operands: Vec<String> = inst.operands.iter().map(render_operand).collect();
    if operands.is_empty() {
        format!("{:08x}  {}", inst.offset, inst.name)
    } else {
        format!("{:08x}  {} {}", inst.offset, inst.name, operands.join(", "))
    }
}

/// Instruction listing for one function. `id` is the bundle index, which
/// [`functions`] reports.
pub fn disassemble(bytes: &[u8], id: u32) -> Result<String, String> {
    let file = parse(bytes)?;
    if id >= file.function_count {
        return Err(format!(
            "function {id} is out of range (bundle has {})",
            file.function_count
        ));
    }
    if file.is_function_unrecognized(id) {
        return Err(format!("function {id} has no trustworthy body"));
    }
    let data = file.function_get(id);
    let start = data.offset as usize;
    let end = start.saturating_add(data.size as usize);
    let code = bytes
        .get(start..end)
        .ok_or_else(|| format!("function {id} body lies outside the bundle"))?;
    let listing = decode_function(code, file.version).map_err(|error| error.to_string())?;
    let mut out = format!("// function {id}");
    let name = function_name(&file, data.name_id);
    if !name.is_empty() {
        out.push_str(&format!(" {name}"));
    }
    for inst in &listing {
        out.push('\n');
        out.push_str(&render(inst));
    }
    Ok(out)
}

/// Decompile one function to readable code. `js` selects full JavaScript
/// emission; otherwise droidsaw prints its intermediate form. Only the parser's
/// bytecode version matters here, so this works on bundles that have no writer.
pub fn decompile(bytes: &[u8], id: u32, js: bool) -> Result<String, String> {
    let file = parse(bytes)?;
    if id >= file.function_count {
        return Err(format!(
            "function {id} is out of range (bundle has {})",
            file.function_count
        ));
    }
    if file.is_function_unrecognized(id) {
        return Err(format!("function {id} has no trustworthy body"));
    }
    decompile_function(&file, bytes, id, js).map_err(|error| error.to_string())
}

/// One page of decompiled functions plus the counts that say how much of the
/// bundle can be reached at all.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DecompilePage {
    pub functions: Vec<DecompiledFunction>,
    /// Functions the filter matched among the trustworthy ones, before paging.
    pub matched: usize,
    /// Index of the first returned function; ask for the next page with
    /// `offset + functions.len()`.
    pub offset: usize,
    /// Functions whose header the parser resolved; only these have a body.
    pub trustworthy: u32,
    pub total_functions: u32,
}

/// Decompile the selected functions one at a time. Whole-bundle decompilation
/// (with inter-procedural argument naming) costs every function in the bundle,
/// which is minutes on a real React Native bundle, so a filter narrows the work
/// first and `limit` caps it.
///
/// Only functions whose header the parser trusts are selected: an unresolved
/// function has no body and no name of its own (the header reads as zeroes), so
/// listing it would put an invented name beside an error. `offset` pages.
pub fn decompile_many(
    bytes: &[u8],
    filter: Option<&str>,
    limit: usize,
    offset: usize,
    js: bool,
) -> Result<DecompilePage, String> {
    let file = parse(bytes)?;
    let needle = filter
        .map(|f| f.to_ascii_lowercase())
        .filter(|f| !f.is_empty());
    let candidates: Vec<u32> = (0..file.function_count)
        .filter(|index| !file.is_function_unrecognized(*index))
        .filter(|index| match &needle {
            None => true,
            Some(needle) => function_name(&file, file.function_get(*index).name_id)
                .to_ascii_lowercase()
                .contains(needle),
        })
        .collect();
    let unrecognized = file.unrecognized_functions().len() as u32;
    let functions = candidates
        .iter()
        .skip(offset)
        .take(limit)
        .map(|&index| {
            let name = function_name(&file, file.function_get(index).name_id);
            let (source, error) = match decompile_function(&file, bytes, index, js) {
                Ok(source) => (Some(source), None),
                Err(error) => (None, Some(error.to_string())),
            };
            DecompiledFunction {
                index,
                name,
                source,
                error,
            }
        })
        .collect();
    Ok(DecompilePage {
        functions,
        matched: candidates.len(),
        offset,
        trustworthy: file.function_count.saturating_sub(unrecognized),
        total_functions: file.function_count,
    })
}
