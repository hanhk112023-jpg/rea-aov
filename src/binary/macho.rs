use crate::binary::objc::parse_objc_metadata;
use crate::binary::strings::extract_strings;
use crate::binary::{
    ExportInfo, ImportInfo, LoadedBinary, ProcedureInfo, SectionInfo, SegmentInfo, SymbolInfo,
};
use crate::error::ReaError;
use goblin::mach::constants::cputype::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64,
};
use goblin::mach::header::{MH_BUNDLE, MH_DYLIB, MH_EXECUTE, MH_OBJECT};
use goblin::mach::load_command::CommandVariant;
use goblin::mach::{Mach, MachO};
use memmap2::Mmap;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

fn prot_string(prot: u32) -> String {
    let r = if prot & 1 != 0 { 'r' } else { '-' };
    let w = if prot & 2 != 0 { 'w' } else { '-' };
    let x = if prot & 4 != 0 { 'x' } else { '-' };
    format!("{r}{w}{x}")
}

fn arch_name(cputype: u32) -> &'static str {
    match cputype {
        CPU_TYPE_ARM64 => "arm64",
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_ARM => "arm",
        CPU_TYPE_X86 => "x86",
        _ => "unknown",
    }
}

fn kind_name(filetype: u32) -> &'static str {
    match filetype {
        MH_EXECUTE => "executable",
        MH_DYLIB => "dylib",
        MH_OBJECT => "object",
        MH_BUNDLE => "bundle",
        _ => "mach-o",
    }
}

fn decode_function_starts(data: &[u8], base_vmaddr: u64) -> Vec<u64> {
    let mut addrs = Vec::new();
    let mut cur = base_vmaddr;
    let mut i = 0;
    while i < data.len() {
        let mut val: u64 = 0;
        let mut shift: u32 = 0;
        let mut valid = false;
        while i < data.len() {
            let byte = data[i];
            i += 1;
            val |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                valid = true;
                break;
            }
            shift = shift.saturating_add(7);
            if shift > 63 {
                break;
            }
        }
        if !valid || val == 0 {
            break;
        }
        cur = cur.saturating_add(val);
        addrs.push(cur);
    }
    addrs
}

pub fn load_macho(
    path: PathBuf,
    sha256: String,
    file_size: u64,
    mmap: Arc<Mmap>,
    mach: Mach<'_>,
) -> Result<LoadedBinary, ReaError> {
    let (macho, slice_offset, slice_size) = match mach {
        Mach::Binary(m) => (m, 0usize, mmap.len()),
        Mach::Fat(fat) => {
            let arches = fat
                .arches()
                .map_err(|e| ReaError::BinaryFormat(format!("invalid fat Mach-O arches: {e}")))?;
            if arches.is_empty() {
                return Err(ReaError::BinaryFormat(
                    "fat Mach-O contains no slices".to_string(),
                ));
            }
            let chosen_idx = arches
                .iter()
                .position(|a| a.cputype == CPU_TYPE_ARM64)
                .unwrap_or(0);
            let arch = &arches[chosen_idx];
            let slice_off = arch.offset as usize;
            let slice_sz = arch.size as usize;
            let container = fat.get(chosen_idx).map_err(|e| {
                ReaError::BinaryFormat(format!("failed to extract Mach-O slice: {e}"))
            })?;
            match container {
                goblin::mach::SingleArch::MachO(m) => (m, slice_off, slice_sz),
                goblin::mach::SingleArch::Archive(_) => {
                    return Err(ReaError::BinaryFormat(
                        "static archive inside fat binary is not supported".to_string(),
                    ));
                }
            }
        }
    };

    build_from_macho(
        path,
        sha256,
        file_size,
        mmap,
        macho,
        slice_offset,
        slice_size,
    )
}

fn build_from_macho(
    path: PathBuf,
    sha256: String,
    file_size: u64,
    mmap: Arc<Mmap>,
    macho: MachO<'_>,
    slice_offset: usize,
    slice_size: usize,
) -> Result<LoadedBinary, ReaError> {
    let slice = &mmap[slice_offset..(slice_offset + slice_size).min(mmap.len())];

    let mut segments = Vec::new();
    let mut sections = Vec::new();
    let mut func_starts_info: Option<(u32, u32)> = None;

    for seg in &macho.segments {
        let seg_name = seg.name().unwrap_or("").to_string();
        segments.push(SegmentInfo {
            name: seg_name.clone(),
            vmaddr: seg.vmaddr,
            vmsize: seg.vmsize,
            fileoff: seg.fileoff,
            filesize: seg.filesize,
            permissions: prot_string(seg.initprot),
            initprot: seg.initprot,
            maxprot: seg.maxprot,
        });
        if let Ok(sects) = seg.sections() {
            for (sec, _) in sects {
                sections.push(SectionInfo {
                    segment: sec.segname().unwrap_or(&seg_name).to_string(),
                    name: sec.name().unwrap_or("").to_string(),
                    addr: sec.addr,
                    size: sec.size,
                    offset: sec.offset as u64,
                    flags: sec.flags,
                });
            }
        }
    }

    for lc in &macho.load_commands {
        if let CommandVariant::FunctionStarts(fs) = lc.command {
            func_starts_info = Some((fs.dataoff, fs.datasize));
        }
    }

    let text_vmaddr = segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map(|s| s.vmaddr)
        .unwrap_or(0);
    let image_base = text_vmaddr;

    let mut symbols = Vec::new();
    let mut proc_map: BTreeMap<u64, (String, String)> = BTreeMap::new();

    if let Some(symtab) = &macho.symbols {
        for (name, nlist) in symtab.iter().flatten() {
            if name.is_empty() {
                continue;
            }
            let is_section = (nlist.n_type & 0x0e) == 0x0e;
            let is_ext = nlist.is_global();
            let is_stab = (nlist.n_type & 0xe0) != 0;
            if is_stab || nlist.n_value == 0 {
                continue;
            }
            symbols.push(SymbolInfo {
                name: name.to_string(),
                address: nlist.n_value,
                kind: if is_section {
                    "section".to_string()
                } else {
                    "symbol".to_string()
                },
                is_external: is_ext,
            });
            if is_section && !name.starts_with("ltmp") {
                proc_map
                    .entry(nlist.n_value)
                    .or_insert_with(|| (name.to_string(), "symtab".to_string()));
            }
        }
    }

    if let Some((dataoff, datasize)) = func_starts_info {
        let start = dataoff as usize;
        let end = start.saturating_add(datasize as usize);
        if end <= slice.len() {
            for addr in decode_function_starts(&slice[start..end], text_vmaddr) {
                proc_map
                    .entry(addr)
                    .or_insert_with(|| (format!("sub_{addr:x}"), "lc_function_starts".to_string()));
            }
        }
    }

    let libraries: Vec<String> = macho
        .libs
        .iter()
        .filter(|s| !s.is_empty() && **s != "self")
        .map(|s| (*s).to_string())
        .collect();

    let mut imports = Vec::new();
    if let Ok(imp_list) = macho.imports() {
        for imp in imp_list {
            imports.push(ImportInfo {
                name: imp.name.to_string(),
                library: Some(imp.dylib.to_string()).filter(|s| !s.is_empty()),
                address: imp.address,
                offset: imp.offset,
            });
        }
    }

    let mut exports = Vec::new();
    if let Ok(exp_list) = macho.exports() {
        for exp in exp_list {
            exports.push(ExportInfo {
                name: exp.name.clone(),
                address: text_vmaddr.saturating_add(exp.offset),
                offset: exp.offset,
            });
            if exp.offset != 0 {
                let va = text_vmaddr.saturating_add(exp.offset);
                proc_map
                    .entry(va)
                    .and_modify(|e| {
                        if e.0.starts_with("sub_") {
                            *e = (exp.name.clone(), "export".to_string());
                        }
                    })
                    .or_insert_with(|| (exp.name, "export".to_string()));
            }
        }
    }

    let objc_meta = parse_objc_metadata(slice, &segments, &sections, image_base);
    for (addr, full_name) in &objc_meta.methods_by_addr {
        proc_map
            .entry(*addr)
            .and_modify(|e| {
                if e.0.starts_with("sub_") || e.1 == "lc_function_starts" {
                    *e = (full_name.clone(), "objc_metadata".to_string());
                }
            })
            .or_insert_with(|| (full_name.clone(), "objc_metadata".to_string()));
    }

    // Build sorted procedures vector and estimate function sizes from next procedure start
    let text_end = sections
        .iter()
        .find(|s| s.name == "__text")
        .map(|s| s.addr.saturating_add(s.size))
        .unwrap_or_else(|| {
            segments
                .iter()
                .find(|s| s.name == "__TEXT")
                .map(|s| s.vmaddr.saturating_add(s.vmsize))
                .unwrap_or(0)
        });

    let entries: Vec<(u64, String, String)> = proc_map
        .into_iter()
        .map(|(addr, (name, source))| (addr, name, source))
        .collect();
    let mut procedures = Vec::with_capacity(entries.len());
    let mut proc_by_addr = HashMap::with_capacity(entries.len());

    for (idx, (addr, name, source)) in entries.iter().enumerate() {
        let next_addr = entries
            .get(idx + 1)
            .map(|e| e.0)
            .unwrap_or(text_end)
            .min(text_end.max(*addr));
        let size = next_addr.saturating_sub(*addr);
        proc_by_addr.insert(*addr, idx);
        procedures.push(ProcedureInfo {
            name: name.clone(),
            address: *addr,
            size,
            source: source.clone(),
        });
    }

    let strings = extract_strings(slice, &sections, &segments);

    Ok(LoadedBinary {
        path,
        sha256,
        file_size,
        format: "mach-o".to_string(),
        kind: kind_name(macho.header.filetype).to_string(),
        architecture: arch_name(macho.header.cputype).to_string(),
        is_64bit: macho.is_64,
        entry_point: macho.entry,
        image_base,
        slice_offset,
        slice_size,
        mmap,
        segments,
        sections,
        procedures,
        proc_by_addr,
        symbols,
        imports,
        exports,
        libraries,
        strings,
        objc_classes: objc_meta.classes,
        objc_methods_by_addr: objc_meta.methods_by_addr,
        objc_selrefs_by_va: objc_meta.selrefs_by_va,
        cfstrings_by_va: objc_meta.cfstrings_by_va,
    })
}
