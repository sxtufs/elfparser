//! DWARF `.debug_info` function recovery using `gimli`.
//!
//! When an ELF binary carries DWARF debug sections (`.debug_info`, `.debug_abbrev`,
//! `.debug_str`), this module extracts `DW_TAG_subprogram` entries to recover
//! function names (`DW_AT_linkage_name` / `DW_AT_name`) and exact `[low_pc, high_pc)`
//! boundaries.

use gimli::{AttributeValue, Dwarf, EndianSlice, LittleEndian, SectionId};
use object::{Object, ObjectSection};

#[derive(Debug, Clone)]
pub struct DwarfFunction {
    pub address: u64,
    pub size: u64,
    pub name: String,
}

/// Extract function names and address ranges from DWARF `.debug_info` if present.
pub fn extract_dwarf_functions(raw: &[u8]) -> Vec<DwarfFunction> {
    let Ok(obj) = object::File::parse(raw) else {
        return Vec::new();
    };
    if obj.section_by_name(".debug_info").is_none() {
        return Vec::new();
    }

    let load_section = |id: SectionId| -> Result<EndianSlice<'_, LittleEndian>, gimli::Error> {
        let data = obj
            .section_by_name(id.name())
            .and_then(|s| s.data().ok())
            .unwrap_or(&[]);
        Ok(EndianSlice::new(data, LittleEndian))
    };

    let Ok(dwarf) = Dwarf::load(load_section) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let mut entries = unit.entries();
        while let Ok(Some((_, entry))) = entries.next_dfs() {
            if entry.tag() != gimli::DW_TAG_subprogram {
                continue;
            }
            let mut low_pc: Option<u64> = None;
            let mut high_pc: Option<u64> = None;
            let mut high_pc_is_offset = false;
            let mut name: Option<String> = None;
            let mut linkage_name: Option<String> = None;

            let mut attrs = entry.attrs();
            while let Ok(Some(attr)) = attrs.next() {
                match attr.name() {
                    gimli::DW_AT_low_pc => {
                        if let Ok(Some(addr)) = dwarf.attr_address(&unit, attr.value()) {
                            low_pc = Some(addr);
                        }
                    }
                    gimli::DW_AT_high_pc => match attr.value() {
                        AttributeValue::Udata(size) => {
                            high_pc = Some(size);
                            high_pc_is_offset = true;
                        }
                        other => {
                            if let Ok(Some(addr)) = dwarf.attr_address(&unit, other) {
                                high_pc = Some(addr);
                                high_pc_is_offset = false;
                            }
                        }
                    },
                    gimli::DW_AT_name => {
                        if let Ok(s) = dwarf.attr_string(&unit, attr.value()) {
                            if let Ok(text) = s.to_string() {
                                name = Some(text.to_string());
                            }
                        }
                    }
                    gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                        if let Ok(s) = dwarf.attr_string(&unit, attr.value()) {
                            if let Ok(text) = s.to_string() {
                                linkage_name = Some(text.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(addr) = low_pc.filter(|&a| a != 0) {
                let size = match high_pc {
                    Some(h) if high_pc_is_offset => h,
                    Some(h) if h > addr => h - addr,
                    _ => 0,
                };
                if let Some(fn_name) = linkage_name.or(name).filter(|s| !s.is_empty()) {
                    out.push(DwarfFunction {
                        address: addr,
                        size,
                        name: fn_name,
                    });
                }
            }
        }
    }
    out
}
