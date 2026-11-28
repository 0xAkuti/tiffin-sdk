//! An app ELF as the Xous loader sees it: the allocated sections, their flags and the bytes
//! they contribute. A port of xous-core `tools/src/elf.rs` `process_minielf`, which
//! `xous-create-detached-app` uses; the code hash must come out the same, so this follows it
//! line by line (padding rules included).

use std::io::{Cursor, Seek, SeekFrom, Write};

use xmas_elf::sections::{ShType, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use xmas_elf::ElfFile;

pub const FLAG_WRITE: u8 = 1;
pub const FLAG_NOCOPY: u8 = 2;
pub const FLAG_EXECUTE: u8 = 4;
pub const FLAG_EH_FRAME: u8 = 8;
pub const FLAG_EH_HEADER: u8 = 0x10;

#[derive(Debug, Clone)]
pub struct Section {
    pub virt: u32,
    pub size: u32,
    pub flags: u8,
    pub name: String,
}

pub struct MiniElf {
    pub entry_point: u32,
    pub sections: Vec<Section>,
    pub program: Vec<u8>,
}

pub fn parse(b: &[u8]) -> Result<MiniElf, String> {
    let elf = ElfFile::new(b).map_err(|e| format!("not an ELF: {e}"))?;
    if elf.header.pt1.class() != xmas_elf::header::Class::ThirtyTwo
        || elf.header.pt2.machine().as_machine() != xmas_elf::header::Machine::RISC_V
    {
        return Err("not a 32-bit RISC-V ELF (build for riscv32imac-unknown-xous-elf)".into());
    }
    let entry_point = elf.header.pt2.entry_point() as u32;
    let mut program_data = Cursor::new(Vec::new());
    let mut sections = vec![];
    let mut program_offset = 0u64;
    let mut section_iter = elf.section_iter().peekable();
    let mut init_offset = 0u64;
    let werr = |e: std::io::Error| e.to_string();
    while let Some(s) = section_iter.next() {
        let mut flags = 0u8;
        let name = s.get_name(&elf).unwrap_or("<<error>>");
        if s.address() == 0 {
            if init_offset == 0 {
                init_offset = if let Some(s) = section_iter.peek() { s.offset() } else { 0 };
            }
            continue;
        }
        let mut size = s.size();
        let no_copy = s.get_type() == Ok(ShType::NoBits);
        if s.flags() & SHF_ALLOC == 0 {
            continue;
        }
        if no_copy {
            flags |= FLAG_NOCOPY;
        }
        if s.flags() & SHF_EXECINSTR != 0 {
            flags |= FLAG_EXECUTE;
        }
        if s.flags() & SHF_WRITE != 0 {
            flags |= FLAG_WRITE;
        }
        if name == ".eh_frame_hdr" {
            flags |= FLAG_EH_HEADER
        } else if name == ".eh_frame" {
            flags |= FLAG_EH_FRAME;
        }
        if s.get_type() != Ok(ShType::NoBits) {
            let section_data = s.raw_data(&elf);
            let pad_amount = if let Some(next_section) = section_iter.peek() {
                let align = next_section.align() as usize;
                let at = section_data.len() + program_offset as usize + init_offset as usize;
                if align != 0 && at % align != 0 {
                    let pad_amount = align - (at % align);
                    if s.address() + size + pad_amount as u64 > next_section.address() {
                        // xous-create-detached-app would panic here on a section past the next one
                        next_section
                            .address()
                            .checked_sub(s.address() + size)
                            .ok_or_else(|| format!("section {name} overlaps the next section"))?
                            as usize
                    } else {
                        pad_amount
                    }
                } else {
                    0
                }
            } else {
                0
            };
            program_data.seek(SeekFrom::Start(program_offset)).map_err(werr)?;
            program_data.write_all(section_data).map_err(werr)?;
            program_offset += section_data.len() as u64;
            if pad_amount != 0 {
                program_data.write_all(&vec![0u8; pad_amount]).map_err(werr)?;
                program_offset += pad_amount as u64;
                size += pad_amount as u64;
            }
        }
        sections.push(Section { virt: s.address() as u32, size: size as u32, flags, name: name.to_string() });
    }
    Ok(MiniElf { entry_point, sections, program: program_data.into_inner() })
}
