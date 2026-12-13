pub mod disasm;
pub mod elf_pe;
pub mod macho;
pub mod objc;
pub mod strings;
pub mod xrefs;

use crate::error::ReaError;
use dashmap::DashMap;
use goblin::Object;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub permissions: String,
    pub initprot: u32,
    pub maxprot: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub segment: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcedureInfo {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub address: u64,
    pub kind: String,
    pub is_external: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportInfo {
    pub name: String,
    pub library: Option<String>,
    pub address: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportInfo {
    pub name: String,
    pub address: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub va: u64,
    pub file_offset: u64,
    pub section: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjcMethodInfo {
    pub kind: String,
    pub selector: String,
    pub full_name: String,
    pub types: String,
    pub imp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjcClassInfo {
    pub name: String,
    pub superclass: Option<String>,
    pub class_addr: u64,
    pub instance_methods: Vec<ObjcMethodInfo>,
    pub class_methods: Vec<ObjcMethodInfo>,
    pub ivars: Vec<String>,
    pub properties: Vec<String>,
    pub protocols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcedureResolution {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub in_table: bool,
}

pub struct LoadedBinary {
    pub path: PathBuf,
    pub sha256: String,
    pub file_size: u64,
    pub format: String,
    pub kind: String,
    pub architecture: String,
    pub is_64bit: bool,
    pub entry_point: u64,
    pub image_base: u64,
    pub slice_offset: usize,
    pub slice_size: usize,
    pub mmap: Arc<Mmap>,
    pub segments: Vec<SegmentInfo>,
    pub sections: Vec<SectionInfo>,
    pub procedures: Vec<ProcedureInfo>,
    pub proc_by_addr: HashMap<u64, usize>,
    pub symbols: Vec<SymbolInfo>,
    pub imports: Vec<ImportInfo>,
    pub exports: Vec<ExportInfo>,
    pub libraries: Vec<String>,
    pub strings: Vec<StringEntry>,
    pub objc_classes: Vec<ObjcClassInfo>,
    pub objc_methods_by_addr: HashMap<u64, String>,
    pub objc_selrefs_by_va: HashMap<u64, String>,
    pub cfstrings_by_va: HashMap<u64, String>,
}

impl std::fmt::Debug for LoadedBinary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedBinary")
            .field("path", &self.path)
            .field("sha256", &self.sha256)
            .field("format", &self.format)
            .field("architecture", &self.architecture)
            .field("procedures", &self.procedures.len())
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct BinaryRegistry {
    by_path: DashMap<PathBuf, Arc<LoadedBinary>>,
}

impl BinaryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&self, path: &Path) -> Result<Arc<LoadedBinary>, ReaError> {
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| ReaError::NotFound(format!("{}: {e}", path.display())))?;
        if let Some(existing) = self.by_path.get(&canonical) {
            return Ok(Arc::clone(existing.value()));
        }
        let loaded = Arc::new(LoadedBinary::open(&canonical)?);
        self.by_path.insert(canonical, Arc::clone(&loaded));
        Ok(loaded)
    }

    pub fn get(&self, path: &Path) -> Option<Arc<LoadedBinary>> {
        self.by_path.get(path).map(|e| Arc::clone(e.value()))
    }
}

pub fn hex_addr(addr: u64) -> String {
    format!("0x{addr:x}")
}

pub fn parse_address(raw: &str) -> Result<u64, ReaError> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16)
            .map_err(|e| ReaError::InvalidInput(format!("invalid hex address '{raw}': {e}")));
    }
    if let Some(hex) = trimmed.strip_prefix("sub_") {
        return u64::from_str_radix(hex, 16)
            .map_err(|e| ReaError::InvalidInput(format!("invalid sub_ address '{raw}': {e}")));
    }
    if trimmed.chars().all(|c| c.is_ascii_hexdigit()) && !trimmed.is_empty() {
        // Treat hex-looking strings containing a-f as hex; pure digits default to decimal unless > 10 digits or callers use 0x
        if trimmed.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
            return u64::from_str_radix(trimmed, 16)
                .map_err(|e| ReaError::InvalidInput(format!("invalid hex address '{raw}': {e}")));
        }
        return trimmed
            .parse::<u64>()
            .map_err(|e| ReaError::InvalidInput(format!("invalid address '{raw}': {e}")));
    }
    Err(ReaError::InvalidInput(format!(
        "cannot parse address '{raw}'"
    )))
}

impl LoadedBinary {
    pub fn open(path: &Path) -> Result<Self, ReaError> {
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| ReaError::NotFound(format!("{}: {e}", path.display())))?;
        let file = File::open(&canonical)?;
        let meta = file.metadata()?;
        let file_size = meta.len();
        if file_size == 0 {
            return Err(ReaError::BinaryFormat("empty file".to_string()));
        }

        // SAFETY: file is opened read-only and stays immutable for analysis lifetime.
        let mmap = Arc::new(unsafe { Mmap::map(&file)? });
        let mmap_owned = Arc::clone(&mmap);

        let mut hasher = Sha256::new();
        hasher.update(&mmap[..]);
        let sha256 = hex::encode(hasher.finalize());

        let obj = Object::parse(&mmap[..])
            .map_err(|e| ReaError::BinaryFormat(format!("failed to parse binary: {e}")))?;

        match obj {
            Object::Mach(mach) => macho::load_macho(canonical, sha256, file_size, mmap_owned, mach),
            Object::Elf(elf) => elf_pe::load_elf(canonical, sha256, file_size, mmap_owned, elf),
            Object::PE(pe) => elf_pe::load_pe(canonical, sha256, file_size, mmap_owned, pe),
            _ => Err(ReaError::BinaryFormat(
                "unsupported binary format (supported: Mach-O, ELF, PE)".to_string(),
            )),
        }
    }

    pub fn slice_bytes(&self) -> &[u8] {
        let start = self.slice_offset.min(self.mmap.len());
        let end = (self.slice_offset + self.slice_size).min(self.mmap.len());
        &self.mmap[start..end]
    }

    pub fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        for seg in &self.segments {
            let end = seg.vmaddr.saturating_add(seg.vmsize);
            if va >= seg.vmaddr && va < end {
                let delta = va - seg.vmaddr;
                if delta < seg.filesize {
                    let off = seg.fileoff.saturating_add(delta) as usize;
                    if off < self.slice_size {
                        return Some(off);
                    }
                }
            }
        }
        None
    }

    pub fn file_offset_to_va(&self, off: u64) -> Option<u64> {
        for seg in &self.segments {
            let end = seg.fileoff.saturating_add(seg.filesize);
            if off >= seg.fileoff && off < end {
                return Some(seg.vmaddr.saturating_add(off - seg.fileoff));
            }
        }
        None
    }

    pub fn is_valid_va(&self, va: u64) -> bool {
        self.va_to_file_offset(va).is_some()
    }

    pub fn is_executable_va(&self, va: u64) -> bool {
        for seg in &self.segments {
            let end = seg.vmaddr.saturating_add(seg.vmsize);
            if va >= seg.vmaddr && va < end && seg.permissions.contains('x') {
                return self.va_to_file_offset(va).is_some();
            }
        }
        false
    }

    pub fn read_va(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_file_offset(va)?;
        let slice = self.slice_bytes();
        let avail = slice.len().saturating_sub(off);
        if avail == 0 {
            return None;
        }
        Some(&slice[off..off + len.min(avail)])
    }

    pub fn read_u32_le(&self, va: u64) -> Option<u32> {
        let b = self.read_va(va, 4)?;
        if b.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64_le(&self, va: u64) -> Option<u64> {
        let b = self.read_va(va, 8)?;
        if b.len() < 8 {
            return None;
        }
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_cstr_va(&self, va: u64, max_len: usize) -> Option<String> {
        let bytes = self.read_va(va, max_len)?;
        let nul = bytes.iter().position(|&b| b == 0)?;
        if nul == 0 {
            return Some(String::new());
        }
        let s = &bytes[..nul];
        if !s.iter().all(|&b| {
            (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r' || b >= 0x80
        }) {
            return None;
        }
        Some(String::from_utf8_lossy(s).into_owned())
    }

    pub fn find_section(&self, seg_name: Option<&str>, sect_name: &str) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|s| s.name == sect_name && seg_name.is_none_or(|seg| s.segment == seg))
    }

    pub fn enclosing_procedure(&self, va: u64) -> Option<&ProcedureInfo> {
        if self.procedures.is_empty() {
            return None;
        }
        let idx = self.procedures.partition_point(|p| p.address <= va);
        if idx == 0 {
            return None;
        }
        let proc = &self.procedures[idx - 1];
        if va < proc.address.saturating_add(proc.size.max(4)) {
            Some(proc)
        } else {
            None
        }
    }

    pub fn resolve_procedure(&self, spec: &str) -> Result<ProcedureResolution, ReaError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ReaError::InvalidInput(
                "procedure specifier cannot be empty".to_string(),
            ));
        }

        // 1. Address specifier (0x..., sub_..., or hex string)
        if let Ok(addr) = parse_address(trimmed) {
            if let Some(&idx) = self.proc_by_addr.get(&addr) {
                let p = &self.procedures[idx];
                return Ok(ProcedureResolution {
                    name: p.name.clone(),
                    address: p.address,
                    size: p.size,
                    in_table: true,
                });
            }
            if self.is_executable_va(addr) || self.is_valid_va(addr) {
                let name = self
                    .objc_methods_by_addr
                    .get(&addr)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{addr:x}"));
                let (_, size) = self.procedure_bounds(addr, 4096);
                return Ok(ProcedureResolution {
                    name,
                    address: addr,
                    size: size as u64,
                    in_table: false,
                });
            }
            return Err(ReaError::NotFound(format!(
                "address 0x{addr:x} is outside mapped segments"
            )));
        }

        // 2. Exact procedure name match
        if let Some(p) = self.procedures.iter().find(|p| p.name == trimmed) {
            return Ok(ProcedureResolution {
                name: p.name.clone(),
                address: p.address,
                size: p.size,
                in_table: true,
            });
        }

        // 3. Exact symbol name match (or leading underscore stripped)
        let alt = trimmed.strip_prefix('_').unwrap_or(trimmed);
        if let Some(p) = self
            .procedures
            .iter()
            .find(|p| p.name == alt || p.name.strip_prefix('_') == Some(alt))
        {
            return Ok(ProcedureResolution {
                name: p.name.clone(),
                address: p.address,
                size: p.size,
                in_table: true,
            });
        }

        // 4. Case-insensitive substring match against procedures
        let lower = trimmed.to_ascii_lowercase();
        let matches: Vec<&ProcedureInfo> = self
            .procedures
            .iter()
            .filter(|p| p.name.to_ascii_lowercase().contains(&lower))
            .take(10)
            .collect();

        if matches.len() == 1 {
            let p = matches[0];
            return Ok(ProcedureResolution {
                name: p.name.clone(),
                address: p.address,
                size: p.size,
                in_table: true,
            });
        }
        if !matches.is_empty() {
            // Prefer exact method selector match (`-[Class selector]`) if unambiguous
            let selector_hits: Vec<&ProcedureInfo> = matches
                .iter()
                .copied()
                .filter(|p| {
                    p.name
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.strip_suffix(']'))
                        == Some(trimmed)
                })
                .collect();
            if selector_hits.len() == 1 {
                let p = selector_hits[0];
                return Ok(ProcedureResolution {
                    name: p.name.clone(),
                    address: p.address,
                    size: p.size,
                    in_table: true,
                });
            }
            let suggestions: Vec<String> = matches
                .iter()
                .take(5)
                .map(|p| format!("{}@0x{:x}", p.name, p.address))
                .collect();
            return Err(ReaError::NotFound(format!(
                "ambiguous procedure '{trimmed}', candidates: {}",
                suggestions.join(", ")
            )));
        }

        Err(ReaError::NotFound(format!(
            "procedure '{trimmed}' not found"
        )))
    }

    pub fn procedure_bounds(&self, addr: u64, max_size: usize) -> (u64, usize) {
        let mut size = max_size;

        // Clamp to next procedure start if available
        let next_idx = self.procedures.partition_point(|p| p.address <= addr);
        if let Some(next) = self.procedures.get(next_idx) {
            let delta = next.address.saturating_sub(addr) as usize;
            if delta > 0 && delta < size {
                size = delta;
            }
        }

        // Clamp to segment end
        for seg in &self.segments {
            let end = seg.vmaddr.saturating_add(seg.vmsize);
            if addr >= seg.vmaddr && addr < end {
                let seg_avail = (end - addr) as usize;
                let file_avail = seg
                    .fileoff
                    .saturating_add(seg.filesize)
                    .saturating_sub(seg.fileoff + (addr - seg.vmaddr))
                    as usize;
                size = size.min(seg_avail).min(file_avail);
                break;
            }
        }

        (addr, size.max(4).min(max_size))
    }
}
