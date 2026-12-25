// SPDX-License-Identifier: GPL-3.0-or-later
// Only the two pinned controllers and the Windows packet codec are compiled.
// No device, OS binding, enumeration, CLI or fallback transport.
#![allow(dead_code)]
use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Read};

mod controllers;
mod nvme {
    use super::*;
    include!("packets.rs");

    pub struct NvmeDevice {
        pub input: RefCell<Cursor<Vec<u8>>>,
        pub count: Cell<usize>,
        pub fail: usize,
    }

    impl NvmeDevice {
        fn record(&self, packet: &AlignedBuffer) -> Result<(), String> {
            let n = self.count.get() + 1;
            self.count.set(n);
            for b in packet.as_bytes() {
                print!("{b:02x}");
            }
            println!();
            if n == self.fail {
                return Err("simulated error".to_owned());
            }
            Ok(())
        }

        pub fn admin_read(&self, op:u8, ns:u32, a:u32, b:u32, c:u32, d:u32, e:u32, f:u32,
                          out:&mut [u8]) -> Result<u32, String> {
            let mut p = build_protocol_command(DataDirection::Read, op, ns, [a,b,c,d,e,f], out.len(), 10);
            let offset = p.header().data_from_device_buffer_offset as usize;
            let result = self.record(&p);
            // Consume this slot even on a simulated read failure.
            self.input.borrow_mut().read_exact(&mut p.as_mut_bytes()[offset..]).unwrap();
            result?;
            p.header_mut().return_status = STORAGE_PROTOCOL_STATUS_SUCCESS;
            copy_protocol_read_data(&p, p.len as u32, op, out)
        }

        pub fn admin_write(&self, op:u8, ns:u32, a:u32, b:u32, c:u32, d:u32, e:u32, f:u32,
                           data:&[u8]) -> Result<u32, String> {
            let mut p = build_protocol_command(DataDirection::Write, op, ns, [a,b,c,d,e,f], data.len(), 10);
            let offset = p.header().data_to_device_buffer_offset as usize;
            p.as_mut_bytes()[offset..].copy_from_slice(data);
            self.record(&p)?;
            p.header_mut().return_status = STORAGE_PROTOCOL_STATUS_SUCCESS;
            validate_protocol_response(&p, p.len as u32, op)
        }
    }

    pub fn completion_checks() {
        let mut p = build_protocol_command(DataDirection::Read, 0xd2, 0, [0; 6], 4096, 10);
        p.header_mut().return_status = STORAGE_PROTOCOL_STATUS_SUCCESS;
        let mut out = [0; 4096];
        assert!(copy_protocol_read_data(&p, 80, 0xd2, &mut out).is_err());
        p.header_mut().data_from_device_transfer_length = 0;
        // At the pinned revision a zero-length read bypasses the short-read guard.
        assert!(copy_protocol_read_data(&p, 80, 0xd2, &mut out).is_ok());
        let mut w = build_protocol_command(DataDirection::Write, 0xc1, 0, [0; 6], 512, 10);
        w.header_mut().return_status = STORAGE_PROTOCOL_STATUS_SUCCESS;
        w.header_mut().data_to_device_transfer_length = 1;
        assert!(validate_protocol_response(&w, 80, 0xc1).is_ok());
    }
}

fn main() {
    nvme::completion_checks();
    let args: Vec<_> = std::env::args().collect();
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let dev = nvme::NvmeDevice {
        input: RefCell::new(Cursor::new(data)), count: Cell::new(0), fail: args[2].parse().unwrap(),
    };
    let result = match args[1].as_str() {
        "phison" => controllers::phison::read_flash_id(&dev),
        "maxio" => controllers::maxio::read_flash_id(&dev),
        _ => panic!("invalid case"),
    };
    match result {
        Err(_) => println!("ERR"),
        Ok(r) => {
            print!("OK {}", r.controller_name);
            for bank in r.banks {
                print!(" {}", bank.bank_num);
            }
            println!();
        }
    }
}
