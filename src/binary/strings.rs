use crate::binary::{SectionInfo, SegmentInfo, StringEntry};

const MAX_EXTRACTED_STRINGS: usize = 200_000;
const MIN_STRING_LEN: usize = 4;
const MAX_STRING_LEN: usize = 1024;

fn is_preferred_string_section(name: &str) -> bool {
    matches!(
        name,
        "__cstring"
            | "__objc_methname"
            | "__objc_classname"
            | "__objc_methtype"
            | "__const"
            | ".rodata"
            | ".rdata"
            | ".data.rel.ro"
    )
}

fn scan_section_strings(bytes: &[u8], sec: &SectionInfo, out: &mut Vec<StringEntry>) {
    let start = sec.offset as usize;
    let end = start.saturating_add(sec.size as usize).min(bytes.len());
    if start >= end {
        return;
    }

    let mut cur_start = None;
    for (idx, &b) in bytes[start..end].iter().enumerate() {
        let pos = start + idx;
        let printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if printable {
            if cur_start.is_none() {
                cur_start = Some(pos);
            }
        } else {
            if let Some(s_off) = cur_start.take() {
                let len = pos - s_off;
                if (MIN_STRING_LEN..=MAX_STRING_LEN).contains(&len) {
                    // For C-string sections require NUL termination, otherwise accept any boundary
                    let value = String::from_utf8_lossy(&bytes[s_off..pos]).into_owned();
                    let delta = (s_off - start) as u64;
                    out.push(StringEntry {
                        va: sec.addr.saturating_add(delta),
                        file_offset: s_off as u64,
                        section: format!("{},{}", sec.segment, sec.name),
                        value,
                    });
                    if out.len() >= MAX_EXTRACTED_STRINGS {
                        return;
                    }
                }
            }
        }
    }

    if let Some(s_off) = cur_start {
        let len = end - s_off;
        if (MIN_STRING_LEN..=MAX_STRING_LEN).contains(&len) && out.len() < MAX_EXTRACTED_STRINGS {
            let value = String::from_utf8_lossy(&bytes[s_off..end]).into_owned();
            let delta = (s_off - start) as u64;
            out.push(StringEntry {
                va: sec.addr.saturating_add(delta),
                file_offset: s_off as u64,
                section: format!("{},{}", sec.segment, sec.name),
                value,
            });
        }
    }
}

pub fn extract_strings(
    bytes: &[u8],
    sections: &[SectionInfo],
    segments: &[SegmentInfo],
) -> Vec<StringEntry> {
    let mut out = Vec::new();

    // Pass 1: priority string/metadata sections
    for sec in sections {
        if is_preferred_string_section(&sec.name) {
            scan_section_strings(bytes, sec, &mut out);
            if out.len() >= MAX_EXTRACTED_STRINGS {
                return out;
            }
        }
    }

    // Pass 2: remaining non-executable data sections
    if out.len() < MAX_EXTRACTED_STRINGS {
        for sec in sections {
            if !is_preferred_string_section(&sec.name)
                && sec.name != "__text"
                && sec.name != ".text"
                && sec.name != "__stubs"
                && sec.offset > 0
            {
                scan_section_strings(bytes, sec, &mut out);
                if out.len() >= MAX_EXTRACTED_STRINGS {
                    return out;
                }
            }
        }
    }

    // Fallback if binary has segments without section headers
    if out.is_empty() {
        for seg in segments {
            if !seg.permissions.contains('x') && seg.filesize > 0 {
                let pseudo_sec = SectionInfo {
                    segment: seg.name.clone(),
                    name: "raw".to_string(),
                    addr: seg.vmaddr,
                    size: seg.filesize,
                    offset: seg.fileoff,
                    flags: 0,
                };
                scan_section_strings(bytes, &pseudo_sec, &mut out);
                if out.len() >= MAX_EXTRACTED_STRINGS {
                    break;
                }
            }
        }
    }

    out
}
