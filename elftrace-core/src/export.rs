//! Whole-library export: every function of a loaded image rendered to one
//! streamed file.
//!
//! The exporters write as they go through a `BufWriter`, so peak memory stays
//! at one function's text instead of the whole listing (a 14 MB `.so` can
//! produce tens of megabytes of C). Each function is decompiled or disassembled
//! through the same primitives the per-function UI uses, so the export never
//! disagrees with what the app shows for one function.
//!
//! Progress is a plain callback (`done`, `total`, current function name) and
//! cancellation is an `AtomicBool` checked between functions. A cancelled
//! export removes its partial file: a truncated listing is worse than none.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::elf_parser::ElfContext;

/// Which text the exporter renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    C,
    Asm,
}

impl ExportFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "c" => Some(Self::C),
            "asm" => Some(Self::Asm),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Asm => "asm",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::C => "C",
            Self::Asm => "ASM",
        }
    }
}

/// One function in the export order (ascending start address).
#[derive(Clone, Debug)]
pub struct ExportFunction {
    pub address: u64,
    /// Start address with the ARM32 Thumb bit cleared; what the UI displays.
    pub start: u64,
    pub size: u64,
    pub name: String,
    pub thumb: bool,
}

/// Result of one export run.
#[derive(Clone, Debug, Default)]
pub struct ExportReport {
    /// Destination the caller asked for (kept even when the run was cancelled).
    pub path: String,
    pub format: String,
    /// Functions the exporter found.
    pub functions: usize,
    /// Functions whose text reached the file.
    pub written: usize,
    pub bytes: u64,
    pub cancelled: bool,
    pub elapsed_ms: u64,
}

impl ExportReport {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(256);
        s.push_str("{\"path\":\"");
        push_json_escaped(&mut s, &self.path);
        s.push_str("\",\"format\":\"");
        s.push_str(&self.format);
        s.push_str("\",\"functions\":");
        s.push_str(&self.functions.to_string());
        s.push_str(",\"written\":");
        s.push_str(&self.written.to_string());
        s.push_str(",\"bytes\":");
        s.push_str(&self.bytes.to_string());
        s.push_str(",\"cancelled\":");
        s.push_str(if self.cancelled { "true" } else { "false" });
        s.push_str(",\"elapsed_ms\":");
        s.push_str(&self.elapsed_ms.to_string());
        s.push('}');
        s
    }
}

fn push_json_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

/// File stem of a binary path, without its directory or extension.
pub fn binary_stem(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("library")
        .trim_end_matches(".so")
        .to_string()
}

/// Destination file name for one format inside `dir`:
/// `<stem>_decompiled.c` and `<stem>.asm`.
pub fn output_path(dir: &Path, binary_path: &str, format: ExportFormat) -> PathBuf {
    let stem = binary_stem(binary_path);
    match format {
        ExportFormat::C => dir.join(format!("{}_decompiled.c", stem)),
        ExportFormat::Asm => dir.join(format!("{}.asm", stem)),
    }
}

/// Enumerate the functions to export: symbols first, then `.eh_frame` FDEs for
/// stripped images, then the entry point. Sizes come from the symbol, the FDE,
/// or the distance to the next function start when neither has one.
pub fn function_index(ctx: &ElfContext) -> Vec<ExportFunction> {
    use object::{Object, ObjectSection, ObjectSegment};

    let obj = object::File::parse(&*ctx.raw).ok();
    let is_arm = obj
        .as_ref()
        .map(|o| o.architecture() == object::Architecture::Arm)
        .unwrap_or(false);

    let mut out: BTreeMap<u64, ExportFunction> = BTreeMap::new();
    let key = |addr: u64| if is_arm { addr & !1 } else { addr };

    // Exported symbols include data objects (`_edata`, JNI descriptor blobs).
    // Decompiling those would produce noise from a data address, so keep only
    // addresses inside an executable segment; when the file has no program
    // headers fall back to the symbol table unfiltered.
    let exec: Vec<(u64, u64)> = obj
        .as_ref()
        .map(|o| {
            o.segments()
                .filter(|s| s.permissions().executable())
                .map(|s| (s.address(), s.address().saturating_add(s.size())))
                .collect()
        })
        .unwrap_or_default();
    let in_exec =
        |addr: u64| exec.is_empty() || exec.iter().any(|(lo, hi)| addr >= *lo && addr < *hi);

    for (&addr, sym) in &ctx.syms_map {
        if addr == 0 || sym.sym.is_empty() || sym.sym.starts_with('$') || !in_exec(addr) {
            continue;
        }
        let name = sym.demangled.clone().unwrap_or_else(|| sym.sym.clone());
        out.entry(key(addr)).or_insert(ExportFunction {
            address: addr,
            start: key(addr),
            size: sym.size,
            name,
            thumb: sym.thumb,
        });
    }

    if let Some(obj) = &obj {
        if let Some(sec) = obj.section_by_name(".eh_frame") {
            if let Ok(data) = sec.data() {
                for (start, size) in crate::discovery::scan_eh_frame(data) {
                    if size == 0 {
                        continue;
                    }
                    let start_addr = key(start);
                    out.entry(start_addr).or_insert(ExportFunction {
                        address: start_addr,
                        start: start_addr,
                        size,
                        name: format!("sub_{:08X}", start_addr),
                        thumb: is_arm && thumb_prologue(ctx, start_addr),
                    });
                }
            }
        }
        let entry = key(obj.entry());
        if entry != 0 {
            out.entry(entry).or_insert(ExportFunction {
                address: entry,
                start: entry,
                size: 0,
                name: "entry".to_string(),
                thumb: is_arm && thumb_prologue(ctx, entry),
            });
        }
    }

    let mut funcs: Vec<ExportFunction> = out.into_values().collect();
    let starts: Vec<u64> = funcs.iter().map(|f| f.start).collect();
    for (i, f) in funcs.iter_mut().enumerate() {
        if f.size > 0 {
            continue;
        }
        // No symbol size and no FDE: the next function start is the best bound.
        let next = starts.get(i + 1).copied().unwrap_or(f.start);
        f.size = next.saturating_sub(f.start).max(4);
    }
    funcs
}

/// Thumb mode guess for an ARM32 address with no symbol: the `push {.., lr}`
/// prologue is `0xB5xx` in Thumb and `0xE92D....` in ARM.
fn thumb_prologue(ctx: &ElfContext, addr: u64) -> bool {
    let Some(off) = ctx.vaddr_to_offset(addr) else {
        return true;
    };
    let off = off as usize;
    if off + 4 > ctx.raw.len() {
        return true;
    }
    let w0 = u32::from_le_bytes(ctx.raw[off..off + 4].try_into().unwrap());
    if (w0 & 0xFFFF_0000) == 0xE92D_0000 {
        return false;
    }
    if (w0 & 0xFF00) == 0xB500 {
        return true;
    }
    true
}

/// Write an ISO-8601-ish UTC stamp without pulling in a date crate.
fn utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-from-civil inverse: days since 1970-01-01 to a date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const C_PREAMBLE: &str = "\
#include <stdint.h>

/* ELFTrace whole-library decompilation.
 * Addresses are virtual addresses in the loaded image, so a `// 0x1234`
 * comment next to a call matches the Disasm view.
 */
typedef unsigned char   undefined1;
typedef unsigned short  undefined2;
typedef unsigned int    undefined4;
typedef unsigned long   undefined8;
typedef signed char     sbyte;
typedef unsigned char   uchar;
typedef unsigned short  ushort;
typedef unsigned int    uint;
typedef unsigned long   ulong;
";

/// Export every function of `ctx` to `output`.
///
/// `progress` is called with `(done, total, current_name)`; it is throttled to
/// the first and last function, every 32nd one, and at most every 150 ms, so a
/// 10k-function export does not flood a JNI callback. Cancelling deletes the
/// partial file and returns a report with `cancelled = true`.
pub fn export_library<F>(
    ctx: &ElfContext,
    output: &Path,
    format: ExportFormat,
    cancel: &AtomicBool,
    mut progress: F,
) -> Result<ExportReport, String>
where
    F: FnMut(usize, usize, &str),
{
    let started = Instant::now();
    let funcs = function_index(ctx);
    let total = funcs.len();
    let mut report = ExportReport {
        path: output.to_string_lossy().to_string(),
        format: format.label().to_string(),
        functions: total,
        ..Default::default()
    };
    if total == 0 {
        return Err("no functions found in this image".to_string());
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {}", parent.display(), e))?;
        }
    }

    let file = std::fs::File::create(output)
        .map_err(|e| format!("cannot create {}: {}", output.display(), e))?;
    let mut writer = std::io::BufWriter::with_capacity(1 << 20, file);
    let mut bytes: u64 = 0;

    let header = match format {
        ExportFormat::C => format!(
            "{}/* Binary: {} | functions: {} | generated: {} */\n\n",
            C_PREAMBLE,
            binary_stem(&ctx.path),
            total,
            utc_stamp()
        ),
        ExportFormat::Asm => format!(
            "; ELFTrace whole-library disassembly\n; Binary: {} | functions: {} | generated: {}\n\n",
            binary_stem(&ctx.path),
            total,
            utc_stamp()
        ),
    };
    bytes += write_all(&mut writer, header.as_bytes())?;

    let mut last_report = Instant::now();
    for (i, func) in funcs.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            drop(writer);
            let _ = std::fs::remove_file(output);
            report.cancelled = true;
            report.bytes = 0;
            report.elapsed_ms = started.elapsed().as_millis() as u64;
            return Ok(report);
        }

        let body = match format {
            ExportFormat::C => {
                // Call the address the symbol carries: an odd ARM32 one is the
                // Thumb bit the backend reads as the mode.
                crate::decompiler::decompile_to_c_structured(ctx, func.address)
            }
            ExportFormat::Asm => crate::decompiler::generate_disassembly_text(ctx, func.address),
        };
        let section = match format {
            ExportFormat::C => format!(
                "\n/* ---- {} @ 0x{:X} ({} bytes) ---- */\n{}\n",
                func.name,
                func.start,
                func.size,
                trim_trailing(&body)
            ),
            ExportFormat::Asm => format!(
                "\n; ---- {} @ 0x{:X} ({} bytes) ----\n{}\n",
                func.name,
                func.start,
                func.size,
                trim_trailing(&body)
            ),
        };
        bytes += write_all(&mut writer, section.as_bytes())?;
        report.written += 1;

        if should_report(i, total, &mut last_report) {
            progress(report.written, total, &func.name);
        }
    }

    writer
        .flush()
        .map_err(|e| format!("cannot flush {}: {}", output.display(), e))?;
    drop(writer);
    report.bytes = bytes;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    progress(report.written, total, "");
    Ok(report)
}

fn should_report(i: usize, total: usize, last: &mut Instant) -> bool {
    let done = i + 1;
    if done == 1 || done == total || done.is_multiple_of(32) {
        *last = Instant::now();
        return true;
    }
    if last.elapsed().as_millis() >= 150 {
        *last = Instant::now();
        return true;
    }
    false
}

fn write_all<W: Write>(w: &mut W, data: &[u8]) -> Result<u64, String> {
    w.write_all(data)
        .map_err(|e| format!("write failed: {}", e))?;
    Ok(data.len() as u64)
}

fn trim_trailing(text: &str) -> &str {
    text.trim_end_matches(['\n', '\r'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn output_names_follow_the_documented_scheme() {
        let dir = Path::new("/storage/emulated/0/Download/ELFTrace");
        assert_eq!(
            output_path(dir, "/data/app/libfoo.so", ExportFormat::C)
                .to_string_lossy()
                .to_string(),
            "/storage/emulated/0/Download/ELFTrace/libfoo_decompiled.c"
        );
        assert_eq!(
            output_path(dir, "libfoo.so", ExportFormat::Asm)
                .to_string_lossy()
                .to_string(),
            "/storage/emulated/0/Download/ELFTrace/libfoo.asm"
        );
    }

    #[test]
    fn report_json_escapes_the_path() {
        let report = ExportReport {
            path: "/a \"b\"\\c.c".to_string(),
            format: "C".to_string(),
            functions: 2,
            written: 2,
            bytes: 10,
            cancelled: false,
            elapsed_ms: 5,
        };
        let json = report.to_json();
        assert!(json.contains("\\\"b\\\""), "{}", json);
        assert!(json.contains("\"written\":2"), "{}", json);
    }
}
