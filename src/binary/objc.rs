use crate::binary::{ObjcClassInfo, ObjcMethodInfo, SectionInfo, SegmentInfo};
use std::collections::HashMap;

pub struct ObjcMetadata {
    pub classes: Vec<ObjcClassInfo>,
    pub methods_by_addr: HashMap<u64, String>,
    pub selrefs_by_va: HashMap<u64, String>,
    pub cfstrings_by_va: HashMap<u64, String>,
}

struct RawReader<'a> {
    bytes: &'a [u8],
    segments: &'a [SegmentInfo],
    image_base: u64,
}

impl<'a> RawReader<'a> {
    fn va_to_offset(&self, va: u64) -> Option<usize> {
        for seg in self.segments {
            let end = seg.vmaddr.saturating_add(seg.vmsize);
            if va >= seg.vmaddr && va < end {
                let delta = va - seg.vmaddr;
                if delta < seg.filesize {
                    let off = seg.fileoff.saturating_add(delta) as usize;
                    if off < self.bytes.len() {
                        return Some(off);
                    }
                }
            }
        }
        None
    }

    fn resolve_ptr(&self, raw: u64) -> Option<u64> {
        if raw == 0 {
            return None;
        }
        if self.va_to_offset(raw).is_some() {
            return Some(raw);
        }
        // Strip PAC / dyld chained-fixup / tagged pointer high bits
        let masked48 = raw & 0x0000_FFFF_FFFF_FFFF;
        if masked48 != 0 && self.va_to_offset(masked48).is_some() {
            return Some(masked48);
        }
        let masked36 = raw & 0x0000_000F_FFFF_FFFF;
        if masked36 != 0 && self.va_to_offset(masked36).is_some() {
            return Some(masked36);
        }
        let rebased = self.image_base.saturating_add(masked36);
        if rebased != 0 && self.va_to_offset(rebased).is_some() {
            return Some(rebased);
        }
        None
    }

    fn read_u32(&self, va: u64) -> Option<u32> {
        let off = self.va_to_offset(va)?;
        let s = self.bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&self, va: u64) -> Option<i32> {
        self.read_u32(va).map(|v| v as i32)
    }

    fn read_u64(&self, va: u64) -> Option<u64> {
        let off = self.va_to_offset(va)?;
        let s = self.bytes.get(off..off + 8)?;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_cstr(&self, va: u64, max_len: usize) -> Option<String> {
        let off = self.va_to_offset(va)?;
        let end = (off + max_len).min(self.bytes.len());
        let slice = &self.bytes[off..end];
        let nul = slice.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }
}

fn find_section<'a>(sections: &'a [SectionInfo], names: &[&str]) -> Option<&'a SectionInfo> {
    sections.iter().find(|s| names.iter().any(|&n| s.name == n))
}

fn read_method_list(
    r: &RawReader<'_>,
    list_va: u64,
    class_name: &str,
    prefix: &str,
    out_methods: &mut Vec<ObjcMethodInfo>,
    methods_by_addr: &mut HashMap<u64, String>,
) {
    let Some(entsize_and_flags) = r.read_u32(list_va) else {
        return;
    };
    let Some(count) = r.read_u32(list_va + 4) else {
        return;
    };
    let count = count.min(4096);
    let is_relative = (entsize_and_flags & 0x8000_0000) != 0;
    let direct_selector = (entsize_and_flags & 0x4000_0000) != 0;
    let raw_entsize = (entsize_and_flags & 0x0000_FFFF) as u64;
    let entsize = if is_relative {
        raw_entsize.max(12)
    } else {
        raw_entsize.max(24)
    };

    for i in 0..count {
        let entry_va = list_va + 8 + (i as u64) * entsize;
        if is_relative {
            let (Some(name_rel), Some(types_rel), Some(imp_rel)) = (
                r.read_i32(entry_va),
                r.read_i32(entry_va + 4),
                r.read_i32(entry_va + 8),
            ) else {
                break;
            };
            let name_target = (entry_va as i64 + name_rel as i64) as u64;
            let types_target = ((entry_va + 4) as i64 + types_rel as i64) as u64;
            let imp_va = ((entry_va + 8) as i64 + imp_rel as i64) as u64;

            let selector = if direct_selector {
                r.read_cstr(name_target, 512)
            } else if let Some(ptr) = r.read_u64(name_target).and_then(|v| r.resolve_ptr(v)) {
                r.read_cstr(ptr, 512)
            } else {
                r.read_cstr(name_target, 512)
            }
            .unwrap_or_else(|| format!("sel_{name_target:x}"));

            let types = r.read_cstr(types_target, 256).unwrap_or_default();
            let full_name = format!("{prefix}[{class_name} {selector}]");
            if imp_va != 0 && r.va_to_offset(imp_va).is_some() {
                methods_by_addr
                    .entry(imp_va)
                    .or_insert_with(|| full_name.clone());
            }
            out_methods.push(ObjcMethodInfo {
                kind: prefix.to_string(),
                selector,
                full_name,
                types,
                imp: imp_va,
            });
        } else {
            let (Some(raw_name), Some(raw_types), Some(raw_imp)) = (
                r.read_u64(entry_va),
                r.read_u64(entry_va + 8),
                r.read_u64(entry_va + 16),
            ) else {
                break;
            };
            let selector = r
                .resolve_ptr(raw_name)
                .and_then(|va| r.read_cstr(va, 512))
                .unwrap_or_else(|| format!("sel_{raw_name:x}"));
            let types = r
                .resolve_ptr(raw_types)
                .and_then(|va| r.read_cstr(va, 256))
                .unwrap_or_default();
            let imp_va = r.resolve_ptr(raw_imp).unwrap_or(0);
            let full_name = format!("{prefix}[{class_name} {selector}]");
            if imp_va != 0 {
                methods_by_addr
                    .entry(imp_va)
                    .or_insert_with(|| full_name.clone());
            }
            out_methods.push(ObjcMethodInfo {
                kind: prefix.to_string(),
                selector,
                full_name,
                types,
                imp: imp_va,
            });
        }
    }
}

fn read_ro_names_list(
    r: &RawReader<'_>,
    list_va: u64,
    item_stride_default: u64,
    name_field_offset: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(entsize) = r.read_u32(list_va) else {
        return out;
    };
    let Some(count) = r.read_u32(list_va + 4) else {
        return out;
    };
    let stride = (entsize as u64).max(item_stride_default);
    for i in 0..count.min(2048) {
        let entry_va = list_va + 8 + (i as u64) * stride;
        if let Some(raw_name) = r.read_u64(entry_va + name_field_offset) {
            if let Some(name_va) = r.resolve_ptr(raw_name) {
                if let Some(s) = r.read_cstr(name_va, 256) {
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

fn read_protocol_list(r: &RawReader<'_>, list_va: u64) -> Vec<String> {
    let mut out = Vec::new();
    let Some(count) = r.read_u64(list_va) else {
        return out;
    };
    for i in 0..count.min(256) {
        let ptr_va = list_va + 8 + i * 8;
        if let Some(proto_va) = r.read_u64(ptr_va).and_then(|v| r.resolve_ptr(v)) {
            // protocol_t: isa(8), mangledName(8)
            if let Some(name_va) = r.read_u64(proto_va + 8).and_then(|v| r.resolve_ptr(v)) {
                if let Some(name) = r.read_cstr(name_va, 256) {
                    if !name.is_empty() {
                        out.push(name);
                    }
                }
            }
        }
    }
    out
}

pub fn parse_objc_metadata(
    bytes: &[u8],
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    image_base: u64,
) -> ObjcMetadata {
    let r = RawReader {
        bytes,
        segments,
        image_base,
    };
    let mut classes = Vec::new();
    let mut methods_by_addr = HashMap::new();
    let mut selrefs_by_va = HashMap::new();
    let mut cfstrings_by_va = HashMap::new();

    // 1. Parse __objc_selrefs
    if let Some(sec) = find_section(sections, &["__objc_selrefs"]) {
        let count = sec.size / 8;
        for i in 0..count {
            let va = sec.addr + i * 8;
            if let Some(target_va) = r.read_u64(va).and_then(|v| r.resolve_ptr(v)) {
                if let Some(sel) = r.read_cstr(target_va, 512) {
                    if !sel.is_empty() {
                        selrefs_by_va.insert(va, sel);
                    }
                }
            }
        }
    }

    // 2. Parse __cfstring (32 bytes per NSConstantString on 64-bit Mach-O)
    if let Some(sec) = find_section(sections, &["__cfstring"]) {
        let count = sec.size / 32;
        for i in 0..count {
            let va = sec.addr + i * 32;
            let flags = r.read_u64(va + 8).unwrap_or(0);
            let is_utf16 = (flags & 0x0010) != 0;
            if !is_utf16 {
                if let Some(ptr_va) = r.read_u64(va + 16).and_then(|v| r.resolve_ptr(v)) {
                    let len = r.read_u64(va + 24).unwrap_or(0).min(1024) as usize;
                    if let Some(off) = r.va_to_offset(ptr_va) {
                        let end = (off + len).min(bytes.len());
                        let text = String::from_utf8_lossy(&bytes[off..end]).into_owned();
                        cfstrings_by_va.insert(va, text);
                    }
                }
            }
        }
    }

    // 3. Parse __objc_classlist
    if let Some(sec) = find_section(sections, &["__objc_classlist"]) {
        let count = (sec.size / 8).min(8192);
        for i in 0..count {
            let ptr_va = sec.addr + i * 8;
            let Some(class_va) = r.read_u64(ptr_va).and_then(|v| r.resolve_ptr(v)) else {
                continue;
            };
            let isa_raw = r.read_u64(class_va).unwrap_or(0);
            let super_raw = r.read_u64(class_va + 8).unwrap_or(0);
            let Some(data_raw) = r.read_u64(class_va + 32) else {
                continue;
            };
            let Some(ro_va) = r.resolve_ptr(data_raw & 0x0000_7FFF_FFFF_FFF8) else {
                continue;
            };

            let class_name = r
                .read_u64(ro_va + 24)
                .and_then(|v| r.resolve_ptr(v))
                .and_then(|va| r.read_cstr(va, 256))
                .unwrap_or_else(|| format!("ObjCClass_{class_va:x}"));

            let superclass = r.resolve_ptr(super_raw).and_then(|sva| {
                r.read_u64(sva + 32)
                    .and_then(|d| r.resolve_ptr(d & 0x0000_7FFF_FFFF_FFF8))
                    .and_then(|sro| r.read_u64(sro + 24))
                    .and_then(|n| r.resolve_ptr(n))
                    .and_then(|nva| r.read_cstr(nva, 256))
            });

            let mut instance_methods = Vec::new();
            if let Some(bm_va) = r.read_u64(ro_va + 32).and_then(|v| r.resolve_ptr(v)) {
                read_method_list(
                    &r,
                    bm_va,
                    &class_name,
                    "-",
                    &mut instance_methods,
                    &mut methods_by_addr,
                );
            }

            let protocols = r
                .read_u64(ro_va + 40)
                .and_then(|v| r.resolve_ptr(v))
                .map(|va| read_protocol_list(&r, va))
                .unwrap_or_default();

            let ivars = r
                .read_u64(ro_va + 48)
                .and_then(|v| r.resolve_ptr(v))
                .map(|va| read_ro_names_list(&r, va, 32, 8))
                .unwrap_or_default();

            let properties = r
                .read_u64(ro_va + 64)
                .and_then(|v| r.resolve_ptr(v))
                .map(|va| read_ro_names_list(&r, va, 16, 0))
                .unwrap_or_default();

            // Metaclass -> class (+) methods
            let mut class_methods = Vec::new();
            if let Some(meta_va) = r.resolve_ptr(isa_raw) {
                if let Some(meta_ro_va) = r
                    .read_u64(meta_va + 32)
                    .and_then(|d| r.resolve_ptr(d & 0x0000_7FFF_FFFF_FFF8))
                {
                    if let Some(cm_va) = r.read_u64(meta_ro_va + 32).and_then(|v| r.resolve_ptr(v))
                    {
                        read_method_list(
                            &r,
                            cm_va,
                            &class_name,
                            "+",
                            &mut class_methods,
                            &mut methods_by_addr,
                        );
                    }
                }
            }

            classes.push(ObjcClassInfo {
                name: class_name,
                superclass,
                class_addr: class_va,
                instance_methods,
                class_methods,
                ivars,
                properties,
                protocols,
            });
        }
    }

    // 4. Parse __objc_catlist (categories)
    if let Some(sec) = find_section(sections, &["__objc_catlist"]) {
        let count = (sec.size / 8).min(4096);
        for i in 0..count {
            let ptr_va = sec.addr + i * 8;
            let Some(cat_va) = r.read_u64(ptr_va).and_then(|v| r.resolve_ptr(v)) else {
                continue;
            };
            let cat_name = r
                .read_u64(cat_va)
                .and_then(|v| r.resolve_ptr(v))
                .and_then(|va| r.read_cstr(va, 256))
                .unwrap_or_else(|| "Category".to_string());
            let cls_name = r
                .read_u64(cat_va + 8)
                .and_then(|v| r.resolve_ptr(v))
                .and_then(|cva| r.read_u64(cva + 32))
                .and_then(|d| r.resolve_ptr(d & 0x0000_7FFF_FFFF_FFF8))
                .and_then(|ro| r.read_u64(ro + 24))
                .and_then(|n| r.resolve_ptr(n))
                .and_then(|nva| r.read_cstr(nva, 256))
                .unwrap_or_else(|| cat_name.clone());
            let display = format!("{cls_name}({cat_name})");

            let mut dummy = Vec::new();
            if let Some(im_va) = r.read_u64(cat_va + 16).and_then(|v| r.resolve_ptr(v)) {
                read_method_list(&r, im_va, &display, "-", &mut dummy, &mut methods_by_addr);
            }
            if let Some(cm_va) = r.read_u64(cat_va + 24).and_then(|v| r.resolve_ptr(v)) {
                read_method_list(&r, cm_va, &display, "+", &mut dummy, &mut methods_by_addr);
            }
        }
    }

    ObjcMetadata {
        classes,
        methods_by_addr,
        selrefs_by_va,
        cfstrings_by_va,
    }
}
