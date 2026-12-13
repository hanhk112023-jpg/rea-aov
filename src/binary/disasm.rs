use crate::binary::{hex_addr, LoadedBinary};
use crate::error::ReaError;
use capstone::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmInstruction {
    pub address: String,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalleeRef {
    pub address: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub addr_u64: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisassemblyResult {
    pub procedure: String,
    pub address: String,
    pub size: usize,
    pub architecture: String,
    pub instruction_count: usize,
    pub instructions: Vec<DisasmInstruction>,
    pub referenced_strings: Vec<String>,
    pub referenced_selectors: Vec<String>,
    pub callees: Vec<CalleeRef>,
}

fn make_capstone(arch: &str) -> Result<Capstone, ReaError> {
    let cs = match arch {
        "arm64" => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .detail(false)
            .build(),
        "x86_64" => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .detail(false)
            .build(),
        "x86" => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .detail(false)
            .build(),
        "arm" => Capstone::new()
            .arm()
            .mode(arch::arm::ArchMode::Arm)
            .detail(false)
            .build(),
        other => {
            return Err(ReaError::BinaryFormat(format!(
                "unsupported architecture for disassembly: {other}"
            )));
        }
    };
    cs.map_err(|e| ReaError::Internal(format!("capstone init failed: {e}")))
}

fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

pub(crate) fn decode_arm64_adrp(pc: u64, word: u32) -> Option<(usize, u64)> {
    if (word & 0x9F00_0000) == 0x9000_0000 {
        let rd = (word & 0x1f) as usize;
        let immlo = ((word >> 29) & 0x3) as u64;
        let immhi = ((word >> 5) & 0x7_FFFF) as u64;
        let imm21 = (immhi << 2) | immlo;
        let offset = sign_extend(imm21, 21) << 12;
        let page = ((pc & !0xFFF) as i64).wrapping_add(offset) as u64;
        return Some((rd, page));
    }
    None
}

pub(crate) fn decode_arm64_adr(pc: u64, word: u32) -> Option<(usize, u64)> {
    if (word & 0x9F00_0000) == 0x1000_0000 {
        let rd = (word & 0x1f) as usize;
        let immlo = ((word >> 29) & 0x3) as u64;
        let immhi = ((word >> 5) & 0x7_FFFF) as u64;
        let imm21 = (immhi << 2) | immlo;
        let offset = sign_extend(imm21, 21);
        let target = (pc as i64).wrapping_add(offset) as u64;
        return Some((rd, target));
    }
    None
}

pub(crate) fn decode_arm64_add_imm(word: u32) -> Option<(usize, usize, u64)> {
    // 64-bit ADD (immediate): 1001_0001_0... (0x9100_0000)
    if (word & 0xFF80_0000) == 0x9100_0000 {
        let rd = (word & 0x1f) as usize;
        let rn = ((word >> 5) & 0x1f) as usize;
        let imm12 = ((word >> 10) & 0xFFF) as u64;
        let sh = (word >> 22) & 1;
        let off = if sh == 1 { imm12 << 12 } else { imm12 };
        return Some((rd, rn, off));
    }
    None
}

pub(crate) fn decode_arm64_ldr_uimm(word: u32) -> Option<(usize, usize, u64)> {
    // Unsigned offset LDR (64-bit: 0xF940_0000, 32-bit: 0xB940_0000)
    let op = word & 0xFFC0_0000;
    if op == 0xF940_0000 || op == 0xB940_0000 {
        let rt = (word & 0x1f) as usize;
        let rn = ((word >> 5) & 0x1f) as usize;
        let imm12 = ((word >> 10) & 0xFFF) as u64;
        let scale = if op == 0xF940_0000 { 8 } else { 4 };
        return Some((rt, rn, imm12 * scale));
    }
    None
}

pub(crate) fn decode_arm64_branch_imm(pc: u64, word: u32) -> Option<(bool, u64)> {
    let op = word & 0xFC00_0000;
    if op == 0x9400_0000 || op == 0x1400_0000 {
        let is_link = op == 0x9400_0000;
        let imm26 = (word & 0x03FF_FFFF) as u64;
        let off = sign_extend(imm26, 26) << 2;
        let target = (pc as i64).wrapping_add(off) as u64;
        return Some((is_link, target));
    }
    None
}

fn describe_target_va(
    bin: &LoadedBinary,
    target_va: u64,
    ref_strings: &mut BTreeSet<String>,
    ref_selectors: &mut BTreeSet<String>,
) -> Option<String> {
    if let Some(sel) = bin.objc_selrefs_by_va.get(&target_va) {
        ref_selectors.insert(sel.clone());
        return Some(format!("sel \"{sel}\""));
    }
    if let Some(cf) = bin.cfstrings_by_va.get(&target_va) {
        let preview: String = cf.chars().take(80).collect();
        ref_strings.insert(preview.clone());
        return Some(format!("@\"{preview}\""));
    }
    if let Some(name) = bin.objc_methods_by_addr.get(&target_va) {
        return Some(name.clone());
    }
    if let Some(&idx) = bin.proc_by_addr.get(&target_va) {
        return Some(bin.procedures[idx].name.clone());
    }
    if let Some(cstr) = bin.read_cstr_va(target_va, 160) {
        if cstr.len() >= 2
            && cstr
                .chars()
                .all(|c| !c.is_control() || c == '\n' || c == '\t')
        {
            ref_strings.insert(cstr.clone());
            return Some(format!("\"{cstr}\""));
        }
    }
    None
}

pub fn disassemble_procedure(
    bin: &LoadedBinary,
    proc_name: &str,
    start_va: u64,
    max_bytes: usize,
    max_instructions: usize,
) -> Result<DisassemblyResult, ReaError> {
    let (_, bounded_sz) = bin.procedure_bounds(start_va, max_bytes.max(16));
    let bytes = bin
        .read_va(start_va, bounded_sz)
        .ok_or_else(|| ReaError::NotFound(format!("cannot read bytes at 0x{start_va:x}")))?;

    let cs = make_capstone(&bin.architecture)?;
    let insns = cs
        .disasm_count(bytes, start_va, max_instructions.max(1))
        .map_err(|e| ReaError::Internal(format!("disassembly failed: {e}")))?;

    let mut reg_pages: [Option<u64>; 32] = [None; 32];
    let mut ref_strings = BTreeSet::new();
    let mut ref_selectors = BTreeSet::new();
    let mut callees_map: HashMap<u64, String> = HashMap::new();
    let mut out_insns = Vec::with_capacity(insns.len());

    let import_by_addr: HashMap<u64, &str> = bin
        .imports
        .iter()
        .filter(|i| i.address != 0)
        .map(|i| (i.address, i.name.as_str()))
        .collect();

    for insn in insns.as_ref() {
        let addr = insn.address();
        let raw_bytes = insn.bytes();
        let mut comment: Option<String> = None;

        if bin.architecture == "arm64" && raw_bytes.len() == 4 {
            let word = u32::from_le_bytes([raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]]);

            if let Some((rd, page)) = decode_arm64_adrp(addr, word) {
                if rd < 31 {
                    reg_pages[rd] = Some(page);
                }
                comment = Some(format!("page 0x{page:x}"));
            } else if let Some((rd, target)) = decode_arm64_adr(addr, word) {
                if rd < 31 {
                    reg_pages[rd] = None;
                }
                comment = describe_target_va(bin, target, &mut ref_strings, &mut ref_selectors)
                    .or_else(|| Some(format!("0x{target:x}")));
            } else if let Some((rd, rn, off)) = decode_arm64_add_imm(word) {
                if rn < 31 {
                    if let Some(page) = reg_pages[rn] {
                        let target = page.wrapping_add(off);
                        comment =
                            describe_target_va(bin, target, &mut ref_strings, &mut ref_selectors)
                                .or_else(|| Some(format!("0x{target:x}")));
                    }
                }
                if rd < 31 && rd != rn {
                    reg_pages[rd] = None;
                }
            } else if let Some((rt, rn, off)) = decode_arm64_ldr_uimm(word) {
                if rn < 31 {
                    if let Some(page) = reg_pages[rn] {
                        let target = page.wrapping_add(off);
                        comment =
                            describe_target_va(bin, target, &mut ref_strings, &mut ref_selectors)
                                .or_else(|| import_by_addr.get(&target).map(|s| format!("got:{s}")))
                                .or_else(|| Some(format!("0x{target:x}")));
                    }
                }
                if rt < 31 {
                    reg_pages[rt] = None;
                }
            } else if let Some((is_link, target)) = decode_arm64_branch_imm(addr, word) {
                let target_name = bin
                    .objc_methods_by_addr
                    .get(&target)
                    .cloned()
                    .or_else(|| {
                        bin.proc_by_addr
                            .get(&target)
                            .map(|&idx| bin.procedures[idx].name.clone())
                    })
                    .or_else(|| import_by_addr.get(&target).map(|s| (*s).to_string()))
                    .unwrap_or_else(|| format!("sub_{target:x}"));
                if is_link {
                    callees_map.insert(target, target_name.clone());
                }
                comment = Some(target_name);
            }
        }

        out_insns.push(DisasmInstruction {
            address: hex_addr(addr),
            bytes: hex::encode(raw_bytes),
            mnemonic: insn.mnemonic().unwrap_or("").to_string(),
            operands: insn.op_str().unwrap_or("").to_string(),
            comment,
        });
    }

    let mut callees: Vec<CalleeRef> = callees_map
        .into_iter()
        .map(|(addr_u64, name)| CalleeRef {
            address: hex_addr(addr_u64),
            name,
            addr_u64,
        })
        .collect();
    callees.sort_by_key(|c| c.addr_u64);

    Ok(DisassemblyResult {
        procedure: proc_name.to_string(),
        address: hex_addr(start_va),
        size: bytes.len(),
        architecture: bin.architecture.clone(),
        instruction_count: out_insns.len(),
        instructions: out_insns,
        referenced_strings: ref_strings.into_iter().collect(),
        referenced_selectors: ref_selectors.into_iter().collect(),
        callees,
    })
}

pub fn generate_native_pseudocode(disasm: &DisassemblyResult, detail: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "// Native Rust reconstruction (Ghidra unavailable or skipped)\n// Procedure: {} @ {} ({} bytes, {} instructions)\n",
        disasm.procedure, disasm.address, disasm.size, disasm.instruction_count
    ));
    if !disasm.referenced_selectors.is_empty() {
        out.push_str("// ObjC Selectors: ");
        out.push_str(&disasm.referenced_selectors.join(", "));
        out.push('\n');
    }
    if !disasm.referenced_strings.is_empty() {
        out.push_str("// Strings: ");
        let quoted: Vec<String> = disasm
            .referenced_strings
            .iter()
            .take(12)
            .map(|s| format!("{s:?}"))
            .collect();
        out.push_str(&quoted.join(", "));
        out.push('\n');
    }

    let clean_ident: String = disasm
        .procedure
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    out.push_str(&format!("void {clean_ident}(void) {{\n"));

    if !disasm.callees.is_empty() {
        out.push_str("  // Direct callees observed:\n");
        for c in &disasm.callees {
            out.push_str(&format!("  //   call {} (); // {}\n", c.name, c.address));
        }
    }

    let include_asm = detail != "summary";
    if include_asm {
        for insn in &disasm.instructions {
            match &insn.comment {
                Some(cmt) => out.push_str(&format!(
                    "  /* {} */ {} {} ; {}\n",
                    insn.address, insn.mnemonic, insn.operands, cmt
                )),
                None => out.push_str(&format!(
                    "  /* {} */ {} {}\n",
                    insn.address, insn.mnemonic, insn.operands
                )),
            }
        }
    } else {
        out.push_str(
            "  /* detail=summary: pass detail=\"complete\" for full annotated instructions */\n",
        );
    }

    out.push_str("}\n");
    out
}
