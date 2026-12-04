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
    /// Of those, how many bodies were recovered from the large header and
    /// proven to decode exactly (disassemblable, not yet decompilable).
    pub resolved_bodies: u32,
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
    /// The parser left this header unresolved but its body was recovered from
    /// the large header and proven to decode exactly.
    pub resolved: bool,
}

pub fn parse(bytes: &[u8]) -> Result<HbcFile<'_>, String> {
    HbcFile::parse(bytes, None).map_err(|error| error.to_string())
}

/// Where one function's bytecode really is in the bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodySpan {
    pub offset: u32,
    pub size: u32,
}

/// Little-endian bitfield read, the numbering Hermes uses for packed headers.
fn bitfield(bytes: &[u8], start: u32, count: u32) -> Option<u32> {
    let mut value = 0u32;
    let mut written = 0u32;
    while written < count {
        let bit = start + written;
        let byte = *bytes.get((bit / 8) as usize)?;
        let take = (8 - bit % 8).min(count - written);
        let mask = (1u32 << take) - 1;
        value |= ((u32::from(byte) >> (bit % 8)) & mask) << written;
        written += take;
    }
    Some(value)
}

/// The body recorded behind an overflowed small header.
///
/// A v98-late bundle ships one of two large-header shapes, and droidsaw refuses
/// to pick when both stay structurally valid, which leaves every overflowed
/// function without a body. The shapes only diverge from byte 35 on, while
/// `offset` (+0) and `bytecodeSizeInBytes` (+12) sit before the split, so the
/// body is readable without deciding the shape at all.
fn large_header_span(bytes: &[u8], entry: &[u8]) -> Option<BodySpan> {
    if entry.len() < 12 || (entry[11] >> 5) & 1 == 0 {
        return None;
    }
    let low = bitfield(entry, 0, 25)?;
    let name8 = bitfield(entry, 46, 8)?;
    let large = usize::try_from((u64::from(name8) << 24) | u64::from(low)).ok()?;
    let word = |at: usize| -> Option<u32> {
        let raw = bytes.get(large + at..large + at + 4)?;
        Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    };
    let span = BodySpan {
        offset: word(0)?,
        size: word(12)?,
    };
    let end = (span.offset as usize).checked_add(span.size as usize)?;
    (span.size > 0 && end <= bytes.len()).then_some(span)
}

/// Whether `span` holds exactly `size` bytes of decodable bytecode and nothing
/// else, which is what lets a recovered body be trusted: a wrong shape or a
/// corrupted header runs out of opcodes before the end or overshoots it.
fn decodes_exactly(bytes: &[u8], span: BodySpan, version: u32) -> bool {
    let Some(code) = bytes.get(span.offset as usize..span.offset as usize + span.size as usize)
    else {
        return false;
    };
    decode_function(code, version).is_ok_and(|listing| {
        listing
            .last()
            .is_some_and(|last| last.offset as usize + last.size as usize == code.len())
    })
}

/// Functions droidsaw marks unrecognized whose large header still names a body
/// that decodes exactly. Each entry is proven on its own, so a bundle where the
/// layout guess would be wrong simply resolves nothing.
pub fn resolved_bodies(bytes: &[u8], file: &HbcFile<'_>) -> Vec<(u32, BodySpan)> {
    let Some((_, start, total)) = file
        .sections
        .iter()
        .find(|(name, _, _)| name == "FunctionHeaders")
    else {
        return Vec::new();
    };
    let count = file.function_count as usize;
    let header_size = (*total as usize) / count.max(1);
    if header_size < 12 {
        return Vec::new();
    }
    let version = file.opcode_version();
    let mut out = Vec::new();
    for index in 0..file.function_count {
        if file.function_get(index).size != 0 {
            continue;
        }
        let at = *start as usize + index as usize * header_size;
        let Some(entry) = bytes.get(at..at + header_size) else {
            continue;
        };
        let Some(span) = large_header_span(bytes, entry) else {
            continue;
        };
        if decodes_exactly(bytes, span, version) {
            out.push((index, span));
        }
    }
    out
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
    let unrecognized = file.unrecognized_functions().len() as u32;
    let mut summary = HermesSummary {
        version: file.version,
        functions: file.function_count,
        strings: file.string_count,
        unrecognized_functions: unrecognized,
        resolved_bodies: if unrecognized == 0 {
            0
        } else {
            resolved_bodies(bytes, &file).len() as u32
        },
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
    let resolved: std::collections::HashMap<u32, BodySpan> =
        resolved_bodies(bytes, &file).into_iter().collect();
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
        let recovered = resolved.get(&index).copied();
        out.push(FunctionInfo {
            index,
            name,
            offset: recovered.map_or(data.offset, |span| span.offset),
            size: recovered.map_or(data.size, |span| span.size),
            params: data.param_count,
            unrecognized: file.is_function_unrecognized(index),
            resolved: recovered.is_some(),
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
        let recovered = resolved_bodies(bytes, &file)
            .into_iter()
            .find(|(index, _)| *index == id)
            .map(|(_, span)| span);
        let Some(span) = recovered else {
            return Err(format!("function {id} has no trustworthy body"));
        };
        return disassemble_span(bytes, &file, id, span);
    }
    let data = file.function_get(id);
    let start = data.offset as usize;
    let end = start.saturating_add(data.size as usize);
    let code = bytes
        .get(start..end)
        .ok_or_else(|| format!("function {id} body lies outside the bundle"))?;
    let listing =
        decode_function(code, file.opcode_version()).map_err(|error| error.to_string())?;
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

/// Render a recovered body, which the parser itself will not hand out.
fn disassemble_span(
    bytes: &[u8],
    file: &HbcFile<'_>,
    id: u32,
    span: BodySpan,
) -> Result<String, String> {
    let code = bytes
        .get(span.offset as usize..span.offset as usize + span.size as usize)
        .ok_or_else(|| format!("function {id} body lies outside the bundle"))?;
    let listing =
        decode_function(code, file.opcode_version()).map_err(|error| error.to_string())?;
    let mut out = format!("// function {id}");
    let name = function_name(file, file.function_get(id).name_id);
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
    /// Unresolved functions whose body was recovered and proven to decode, so
    /// they can be disassembled even though droidsaw will not decompile them.
    pub resolved_bodies: u32,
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
    let recoverable = if unrecognized == 0 {
        0
    } else {
        resolved_bodies(bytes, &file).len() as u32
    };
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
        resolved_bodies: recoverable,
        total_functions: file.function_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v98-late SmallFuncHeader: offset in bits 0..24, function name in
    /// bits 46..53, overflowed in bit 5 of the last byte.
    fn small_header(offset: u32, name8: u8) -> Vec<u8> {
        let mut entry = vec![0u8; 12];
        entry[0..4].copy_from_slice(&offset.to_le_bytes());
        entry[5] = (name8 & 0x03) << 6;
        entry[6] = (name8 >> 2) & 0x3f;
        entry[11] |= 0x20;
        entry
    }

    fn image(offset: u32, name8: u8, body: u32, size: u32) -> Vec<u8> {
        let large = ((name8 as usize) << 24) | offset as usize;
        let mut bytes = vec![0u8; large + 40 + 64];
        bytes[large..large + 4].copy_from_slice(&body.to_le_bytes());
        bytes[large + 12..large + 16].copy_from_slice(&size.to_le_bytes());
        bytes
    }

    #[test]
    fn reads_a_body_that_the_shapes_agree_on() {
        let (offset, name8, body, size) = (0x0400, 0x00, 1030u32, 24u32);
        let bytes = image(offset, name8, body, size);
        let span = large_header_span(&bytes, &small_header(offset, name8)).expect("span");
        assert_eq!(span, BodySpan { offset: body, size });
        // The 8-bit function-name field is the high byte of the header address,
        // so a wrong name lands somewhere else and must not answer.
        assert_eq!(large_header_span(&bytes, &small_header(offset, 0x01)), None);
    }

    #[test]
    fn refuses_headers_it_cannot_trust() {
        let (offset, name8) = (0x0400, 0x00);
        let bytes = image(offset, name8, 2048, 24);

        let mut plain = small_header(offset, name8);
        plain[11] &= !0x20;
        assert_eq!(large_header_span(&bytes, &plain), None, "not overflowed");

        assert_eq!(
            large_header_span(&bytes[..1024], &small_header(offset, name8)),
            None,
            "header outside the image"
        );

        let empty = image(offset, name8, 2048, 0);
        assert_eq!(
            large_header_span(&empty, &small_header(offset, name8)),
            None,
            "no size"
        );

        let past_the_end = image(offset, name8, 4000, 24);
        assert_eq!(
            large_header_span(&past_the_end, &small_header(offset, name8)),
            None,
            "body outside the image"
        );
    }

    #[test]
    fn proves_a_body_decodes_exactly() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sample.hbc"
        ))
        .expect("sample.hbc fixture");
        let file = parse(&bytes).expect("parses");
        let version = file.opcode_version();
        let data = file.function_get(0);
        let whole = BodySpan {
            offset: data.offset,
            size: data.size,
        };
        assert!(decodes_exactly(&bytes, whole, version));
        let short = BodySpan {
            offset: data.offset,
            size: data.size - 1,
        };
        assert!(
            !decodes_exactly(&bytes, short, version),
            "a truncated body cannot prove itself"
        );
        let outside = BodySpan {
            offset: bytes.len() as u32 - 1,
            size: 16,
        };
        assert!(
            !decodes_exactly(&bytes, outside, version),
            "a span outside the image cannot prove itself"
        );
    }
}
