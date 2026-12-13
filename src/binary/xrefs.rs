use crate::binary::disasm::{
    decode_arm64_add_imm, decode_arm64_adr, decode_arm64_adrp, decode_arm64_branch_imm,
    decode_arm64_ldr_uimm,
};
use crate::binary::{hex_addr, LoadedBinary};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrefEntry {
    pub from_address: String,
    pub from_procedure: Option<String>,
    pub from_procedure_address: Option<String>,
    pub kind: String,
    pub section: String,
}

fn find_code_xrefs_arm64(
    bin: &LoadedBinary,
    target_va: u64,
    limit: usize,
    out: &mut Vec<XrefEntry>,
) {
    let target_page = target_va & !0xFFF;
    let target_page_off = target_va & 0xFFF;
    let slice = bin.slice_bytes();

    for sec in &bin.sections {
        if sec.name != "__text" && (sec.flags & 0x8000_0000 == 0) {
            continue;
        }
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(slice.len());
        if start + 4 > end {
            continue;
        }
        let code = &slice[start..end];
        let num_words = code.len() / 4;
        let sec_label = format!("{},{}", sec.segment, sec.name);

        for idx in 0..num_words {
            if out.len() >= limit {
                return;
            }
            let off = idx * 4;
            let pc = sec.addr + off as u64;
            let word = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);

            if let Some((is_link, target)) = decode_arm64_branch_imm(pc, word) {
                if target == target_va {
                    let proc_info = bin.enclosing_procedure(pc);
                    out.push(XrefEntry {
                        from_address: hex_addr(pc),
                        from_procedure: proc_info.map(|p| p.name.clone()),
                        from_procedure_address: proc_info.map(|p| hex_addr(p.address)),
                        kind: if is_link {
                            "call".to_string()
                        } else {
                            "branch".to_string()
                        },
                        section: sec_label.clone(),
                    });
                }
                continue;
            }

            if let Some((_, target)) = decode_arm64_adr(pc, word) {
                if target == target_va {
                    let proc_info = bin.enclosing_procedure(pc);
                    out.push(XrefEntry {
                        from_address: hex_addr(pc),
                        from_procedure: proc_info.map(|p| p.name.clone()),
                        from_procedure_address: proc_info.map(|p| hex_addr(p.address)),
                        kind: "adr".to_string(),
                        section: sec_label.clone(),
                    });
                }
                continue;
            }

            if let Some((rd, page)) = decode_arm64_adrp(pc, word) {
                if page == target_page {
                    // Look ahead up to 6 instructions for ADD or LDR using rd
                    let look_end = (idx + 7).min(num_words);
                    for j in (idx + 1)..look_end {
                        let j_off = j * 4;
                        let j_pc = sec.addr + j_off as u64;
                        let j_word = u32::from_le_bytes([
                            code[j_off],
                            code[j_off + 1],
                            code[j_off + 2],
                            code[j_off + 3],
                        ]);
                        if let Some((_, rn, add_off)) = decode_arm64_add_imm(j_word) {
                            if rn == rd && add_off == target_page_off {
                                let proc_info = bin.enclosing_procedure(j_pc);
                                out.push(XrefEntry {
                                    from_address: hex_addr(j_pc),
                                    from_procedure: proc_info.map(|p| p.name.clone()),
                                    from_procedure_address: proc_info.map(|p| hex_addr(p.address)),
                                    kind: "adrp_add".to_string(),
                                    section: sec_label.clone(),
                                });
                                break;
                            }
                        } else if let Some((_, rn, ldr_off)) = decode_arm64_ldr_uimm(j_word) {
                            if rn == rd && ldr_off == target_page_off {
                                let proc_info = bin.enclosing_procedure(j_pc);
                                out.push(XrefEntry {
                                    from_address: hex_addr(j_pc),
                                    from_procedure: proc_info.map(|p| p.name.clone()),
                                    from_procedure_address: proc_info.map(|p| hex_addr(p.address)),
                                    kind: "adrp_ldr".to_string(),
                                    section: sec_label.clone(),
                                });
                                break;
                            }
                        } else if let Some((other_rd, _)) = decode_arm64_adrp(j_pc, j_word) {
                            if other_rd == rd {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn find_pointer_xrefs(bin: &LoadedBinary, target_va: u64, limit: usize, out: &mut Vec<XrefEntry>) {
    let ptr_size = if bin.is_64bit { 8 } else { 4 };
    let slice = bin.slice_bytes();

    for sec in &bin.sections {
        if sec.name == "__text" || sec.name == ".text" || sec.size < ptr_size as u64 {
            continue;
        }
        let start = sec.offset as usize;
        let end = start.saturating_add(sec.size as usize).min(slice.len());
        if start + ptr_size > end {
            continue;
        }
        let sec_label = format!("{},{}", sec.segment, sec.name);
        let mut off = start;
        while off + ptr_size <= end {
            if out.len() >= limit {
                return;
            }
            let val = if ptr_size == 8 {
                let raw = u64::from_le_bytes([
                    slice[off],
                    slice[off + 1],
                    slice[off + 2],
                    slice[off + 3],
                    slice[off + 4],
                    slice[off + 5],
                    slice[off + 6],
                    slice[off + 7],
                ]);
                raw & 0x0000_FFFF_FFFF_FFFF
            } else {
                u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
                    as u64
            };
            if val == target_va {
                let va = sec.addr + (off - start) as u64;
                out.push(XrefEntry {
                    from_address: hex_addr(va),
                    from_procedure: None,
                    from_procedure_address: None,
                    kind: "pointer".to_string(),
                    section: sec_label.clone(),
                });
            }
            off += ptr_size;
        }
    }
}

pub fn find_xrefs_to(bin: &LoadedBinary, target_va: u64, limit: usize) -> Vec<XrefEntry> {
    let mut out = Vec::new();
    let max_hits = limit.clamp(1, 2000);
    if bin.architecture == "arm64" {
        find_code_xrefs_arm64(bin, target_va, max_hits, &mut out);
    }
    if out.len() < max_hits {
        find_pointer_xrefs(bin, target_va, max_hits, &mut out);
    }
    out
}
