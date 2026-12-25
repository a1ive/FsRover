// SPDX-License-Identifier: GPL-3.0-or-later
// Compiled only by compare.py beside the pinned Rust parser sources.
// No platform transport modules, handles, probing or device paths.
#![allow(dead_code)]
use std::cell::{Cell, RefCell};
use std::io::{self, BufRead, Cursor, Read};

mod controllers;
mod detect;
mod nand_db {
    include!("nand_db.rs");

    pub fn fields(id: &[u8]) -> String {
        let name = manufacturer_name(id[0]);
        let cell = cell_type(id);
        let page = page_size(id);
        let description = describe_flash(id);
        let mut tech = description.strip_prefix(name).unwrap().trim();
        for suffix in [page, cell] {
            tech = tech.strip_suffix(suffix).unwrap().trim();
        }
        format!("{name}\t{cell}\t{tech}\t{page}")
    }
}

mod nvme {
    pub type NvmeDevice = super::Replay;
    include!("nvme_fields.rs");
}

mod ata {
    pub type AtaDevice = super::Replay;
    include!("ata_fields.rs");
}

struct Replay {
    input: RefCell<Cursor<Vec<u8>>>,
    skip: Cell<usize>,
}

type Status = Result<(), String>;

impl Replay {
    fn next(&self, buf: &mut [u8]) -> Status {
        if self.skip.get() > 0 {
            self.skip.set(self.skip.get() - 1);
            buf.fill(0);
        } else {
            self.input.borrow_mut().read_exact(buf).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn admin_read(&self, _:u8, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32, buf:&mut [u8]) -> Status { self.next(buf) }
    fn admin_write(&self, _:u8, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32, _:&[u8]) -> Status { Ok(()) }
    fn admin_no_data(&self, _:u8, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32, _:u32) -> Status { Ok(()) }
    fn ata_read(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, buf:&mut [u8]) -> Status { self.next(buf) }
    fn ata_dma_read(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, buf:&mut [u8]) -> Status { self.next(buf) }
    fn ata_read_ext(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, buf:&mut [u8]) -> Status { self.next(buf) }
    fn ata_write(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:&[u8]) -> Status { Ok(()) }
    fn ata_no_data(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8) -> Status { Ok(()) }
    fn ata_no_data_ext(&self, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8, _:u8) -> Status { Ok(()) }
}

fn main() {
    use controllers::*;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split('\t').collect();
        let s = f.last().unwrap();
        let mut data: Vec<u8> = (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect();
        let kind = f[0];
        if kind == "id_ata" {
            let id = ata::parse_ata_identify(data.as_slice().try_into().unwrap());
            println!("0\t0\t{}\t{}", id.model, id.firmware);
            continue;
        }
        if kind == "id_nvme" {
            let id = nvme::parse_identify(data.as_slice().try_into().unwrap());
            println!("{}\t{}\t{}\t{}", id.vid, id.ssvid, id.model, id.firmware);
            continue;
        }
        if kind == "db" {
            println!("{}", nand_db::fields(&data));
            continue;
        }
        let info = nvme::ControllerInfo {
            vid: u16::from_str_radix(f[1], 16).unwrap(),
            ssvid: u16::from_str_radix(f[2], 16).unwrap(),
            model: f[3].into(), firmware: f[4].into(), serial: String::new(),
        };
        let candidate = match kind {
            "ata_identify" | "smi_fid" | "smi_r1" | "smi_r5" | "rtl_sata" | "rtl_ext" | "sandforce" | "yeestor" | "jm" =>
                smi_sata::detect_from_firmware(f[4]).or_else(|| rtl_sata::detect_from_firmware(f[4]))
                    .unwrap_or("").to_string(),
            _ => detect::detect_metadata(&info).map(|x| x.name().to_string()).unwrap_or_default(),
        };
        // Empty earlier pages select a secondary response in the reference.
        let skip = match kind { "rtl2" | "rtl_ext" | "smi_r1" => 1, "smi_r5" => 2, _ => 0 };
        if kind == "smi_r1" { data.resize(1024, 0); }
        let dev = Replay { input: RefCell::new(Cursor::new(data.clone())), skip: Cell::new(skip) };
        let result = match kind {
            "smi" => smi::read_flash_id(&dev),
            "innogrit" => innogrit::read_flash_id(&dev),
            "phison" | "phison_banks" => phison::read_flash_id(&dev),
            "rtl1" => rtl::read_flash_id(&dev, &detect::RtlVariant::V1),
            "rtl2" => rtl::read_flash_id(&dev, &detect::RtlVariant::V2),
            "marvell" => marvell::read_flash_id(&dev),
            "maxio" => maxio::read_flash_id(&dev),
            "tenafe" => tenafe::read_flash_id(&dev),
            "ata_identify" => ata_identify_fid::extract_from_identify(data.as_slice().try_into().unwrap()).ok_or("no ID".into()),
            "smi_fid" | "smi_r1" | "smi_r5" => smi_sata::read_flash_id(&dev),
            "rtl_sata" | "rtl_ext" => rtl_sata::read_flash_id(&dev),
            "sandforce" => sandforce::read_flash_id(&dev),
            "yeestor" => yeestor::read_flash_id(&dev),
            "jm" => jm_sata::read_flash_id(&dev, &jm_sata::read_firmware_id(&dev).unwrap()),
            _ => unreachable!(),
        }.unwrap();
        print!("{candidate}\t{}", result.controller_name);
        for b in result.banks {
            print!("\t{}:", b.bank_num);
            for v in b.flash_id { print!("{v:02X}"); }
        }
        println!();
    }
}
