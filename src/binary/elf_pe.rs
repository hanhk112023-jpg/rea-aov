use crate::binary::strings::extract_strings;
use crate::binary::{
    ExportInfo, ImportInfo, LoadedBinary, ProcedureInfo, SectionInfo, SegmentInfo, SymbolInfo,
};
use crate::error::ReaError;
use goblin::elf::{header as elf_hdr, program_header, Elf};
use goblin::pe::PE;
use memmap2::Mmap;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

fn elf_prot(flags: u32) -> String {
    let r = if flags & program_header::PF_R != 0 {
        'r'
    } else {
        '-'
    };
    let w = if flags & program_header::PF_W != 0 {
        'w'
    } else {
        '-'
    };
    let x = if flags & program_header::PF_X != 0 {
        'x'
    } else {
        '-'
    };
    format!("{r}{w}{x}")
}

fn elf_arch(machine: u16) -> &'static str {
    match machine {
        elf_hdr::EM_AARCH64 => "arm64",
        elf_hdr::EM_X86_64 => "x86_64",
        elf_hdr::EM_ARM => "arm",
        elf_hdr::EM_386 => "x86",
        _ => "unknown",
    }
}

pub fn load_elf(
    path: PathBuf,
    sha256: String,
    file_size: u64,
    mmap: Arc<Mmap>,
    elf: Elf<'_>,
) -> Result<LoadedBinary, ReaError> {
    let mut segments = Vec::new();
    for (idx, ph) in elf.program_headers.iter().enumerate() {
        if ph.p_type == program_header::PT_LOAD {
            segments.push(SegmentInfo {
                name: format!("LOAD_{idx}"),
                vmaddr: ph.p_vaddr,
                vmsize: ph.p_memsz,
                fileoff: ph.p_offset,
                filesize: ph.p_filesz,
                permissions: elf_prot(ph.p_flags),
                initprot: ph.p_flags,
                maxprot: ph.p_flags,
            });
        }
    }

    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        if !name.is_empty() {
            sections.push(SectionInfo {
                segment: "ELF".to_string(),
                name,
                addr: sh.sh_addr,
                size: sh.sh_size,
                offset: sh.sh_offset,
                flags: sh.sh_flags as u32,
            });
        }
    }

    let mut symbols = Vec::new();
    let mut proc_map: BTreeMap<u64, (String, u64, String)> = BTreeMap::new();
    for sym in elf.syms.iter().chain(elf.dynsyms.iter()) {
        let name = elf
            .strtab
            .get_at(sym.st_name)
            .or_else(|| elf.dynstrtab.get_at(sym.st_name))
            .unwrap_or("")
            .to_string();
        if name.is_empty() || sym.st_value == 0 {
            continue;
        }
        let is_func = sym.is_function();
        symbols.push(SymbolInfo {
            name: name.clone(),
            address: sym.st_value,
            kind: if is_func {
                "func".to_string()
            } else {
                "symbol".to_string()
            },
            is_external: sym.st_bind() == goblin::elf::sym::STB_GLOBAL,
        });
        if is_func {
            proc_map
                .entry(sym.st_value)
                .or_insert_with(|| (name, sym.st_size, "elf_sym".to_string()));
        }
    }

    let mut imports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if sym.is_import() {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    imports.push(ImportInfo {
                        name: name.to_string(),
                        library: None,
                        address: sym.st_value,
                        offset: 0,
                    });
                }
            }
        }
    }

    let mut exports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if !sym.is_import() && sym.st_value != 0 {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    exports.push(ExportInfo {
                        name: name.to_string(),
                        address: sym.st_value,
                        offset: 0,
                    });
                }
            }
        }
    }

    let mut procedures = Vec::new();
    let mut proc_by_addr = HashMap::new();
    for (idx, (addr, (name, sz, source))) in proc_map.into_iter().enumerate() {
        proc_by_addr.insert(addr, idx);
        procedures.push(ProcedureInfo {
            name,
            address: addr,
            size: sz,
            source,
        });
    }

    let image_base = segments.iter().map(|s| s.vmaddr).min().unwrap_or(0);
    let strings = extract_strings(&mmap[..], &sections, &segments);
    let kind = match elf.header.e_type {
        elf_hdr::ET_EXEC => "executable",
        elf_hdr::ET_DYN => "shared_object",
        elf_hdr::ET_REL => "relocatable",
        _ => "elf",
    };

    Ok(LoadedBinary {
        path,
        sha256,
        file_size,
        format: "elf".to_string(),
        kind: kind.to_string(),
        architecture: elf_arch(elf.header.e_machine).to_string(),
        is_64bit: elf.is_64,
        entry_point: elf.entry,
        image_base,
        slice_offset: 0,
        slice_size: mmap.len(),
        mmap,
        segments,
        sections,
        procedures,
        proc_by_addr,
        symbols,
        imports,
        exports,
        libraries: elf.libraries.iter().map(|s| (*s).to_string()).collect(),
        strings,
        objc_classes: Vec::new(),
        objc_methods_by_addr: HashMap::new(),
        objc_selrefs_by_va: HashMap::new(),
        cfstrings_by_va: HashMap::new(),
    })
}

pub fn load_pe(
    path: PathBuf,
    sha256: String,
    file_size: u64,
    mmap: Arc<Mmap>,
    pe: PE<'_>,
) -> Result<LoadedBinary, ReaError> {
    let image_base = pe.image_base;
    let mut segments = Vec::new();
    let mut sections = Vec::new();

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("").to_string();
        let vmaddr = image_base.saturating_add(sec.virtual_address as u64);
        let vmsize = sec.virtual_size as u64;
        let fileoff = sec.pointer_to_raw_data as u64;
        let filesize = sec.size_of_raw_data as u64;
        let chars = sec.characteristics;
        let perm = format!(
            "{}{}{}",
            if chars & 0x4000_0000 != 0 { 'r' } else { '-' },
            if chars & 0x8000_0000 != 0 { 'w' } else { '-' },
            if chars & 0x2000_0000 != 0 { 'x' } else { '-' },
        );
        segments.push(SegmentInfo {
            name: name.clone(),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            permissions: perm,
            initprot: chars,
            maxprot: chars,
        });
        sections.push(SectionInfo {
            segment: "PE".to_string(),
            name,
            addr: vmaddr,
            size: vmsize,
            offset: fileoff,
            flags: chars,
        });
    }

    let imports: Vec<ImportInfo> = pe
        .imports
        .iter()
        .map(|i| ImportInfo {
            name: i.name.to_string(),
            library: Some(i.dll.to_string()),
            address: image_base.saturating_add(i.rva as u64),
            offset: i.offset as u64,
        })
        .collect();

    let mut exports = Vec::new();
    let mut procedures = Vec::new();
    let mut proc_by_addr = HashMap::new();
    for exp in &pe.exports {
        let name = exp
            .name
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("export_{:x}", exp.rva));
        let va = image_base.saturating_add(exp.rva as u64);
        exports.push(ExportInfo {
            name: name.clone(),
            address: va,
            offset: exp.offset.unwrap_or(0) as u64,
        });
        proc_by_addr.insert(va, procedures.len());
        procedures.push(ProcedureInfo {
            name,
            address: va,
            size: 0,
            source: "pe_export".to_string(),
        });
    }

    let arch = match pe.header.coff_header.machine {
        0x8664 => "x86_64",
        0xAA64 => "arm64",
        0x014c => "x86",
        0x01c0 | 0x01c4 => "arm",
        _ => "unknown",
    };
    let strings = extract_strings(&mmap[..], &sections, &segments);

    Ok(LoadedBinary {
        path,
        sha256,
        file_size,
        format: "pe".to_string(),
        kind: if pe.is_lib { "dll" } else { "executable" }.to_string(),
        architecture: arch.to_string(),
        is_64bit: pe.is_64,
        entry_point: image_base.saturating_add(pe.entry as u64),
        image_base,
        slice_offset: 0,
        slice_size: mmap.len(),
        mmap,
        segments,
        sections,
        procedures,
        proc_by_addr,
        symbols: Vec::new(),
        imports,
        exports,
        libraries: pe.libraries.iter().map(|s| (*s).to_string()).collect(),
        strings,
        objc_classes: Vec::new(),
        objc_methods_by_addr: HashMap::new(),
        objc_selrefs_by_va: HashMap::new(),
        cfstrings_by_va: HashMap::new(),
    })
}
