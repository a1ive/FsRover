# SSD Flash ID

The static C++20 decoder reads saved pages. The separate experimental
[DeviceTool](plugin.cpp) uses only standard Identify. See the
[build and replay instructions](../../tests/plugin/flashid/README.md).
The module does not link SMART or libsmartmon. It has no automatic probe,
external command, arbitrary path, vendor command or bridge fallback.

## Live device policy

The [production list](profiles.cpp) of confirmed SATA model and firmware
pairs is **empty**. The reference mentions Yeestor/SiliconGo but does not
establish a model and firmware pair. Even a known manufacturer byte at
0x127 is insufficient. The positive test profile exists only in
[simulated.cpp](../../tests/plugin/flashid/simulated.cpp). A production
query currently returns unsupported or a more specific error, with no
NAND report. Do not ship the test module.

Each explicit open or refresh takes a new handle, rechecks the host target
and local mapping on both sides of Identify, and closes before returning.
Only a confirmed ATA pair can reach the embedded decoder. Require printable
model and firmware, word 217 equal to 1 and a valid checksum when present.
Read bytes 295 through 302 in wire order with no inferred Bank number.
NVMe controller metadata provides candidate evidence only. Its unsupported
diagnostic can include the clues.

| Platform | Eligibility and one permitted command |
|---|---|
| [Windows](transport/windows.cpp) SATA | PhysicalDrive number, whole disk GUID, fixed media, matching SATA device and adapter, storahci port, no seek penalty. Synchronous [ATA pass-through](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_ata_pass_through) with DATA_IN, 0xEC, one 512-byte sector, 10 s. The OS requires read and write handle rights for this IOCTL. |
| Windows NVMe | Same identity and SSD checks with matching NVMe buses and stornvme port. [Adapter protocol query](https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices) for Identify Controller, CNS 1, 4096 bytes. Cancel a pending request after 10 s, then drain completion. |
| [Linux x64](transport/linux.cpp) SATA | ABI 1.2 whole block locator, sysfs ancestry, diskseq, read-only verified node, non-rotating, libata with ahci. SG_IO ATA PASS-THROUGH(16) PIO data-in, 0xEC, 512 bytes, zero residual, 10 s. |
| Linux x64 NVMe | Same block checks, unique namespace and PCIe controller with nvme driver. NVME_IOCTL_ADMIN_CMD Identify 0x06, NSID 0, CNS 1, 4096 bytes, 10 s. This ioctl reports completion status without a separate residual count. |

Unknown mappings, USB, RAID and VMD presentations are excluded. Windows
checks the reported [adapter port](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ns-ntddscsi-_scsi_address)
and its driver name in the system hardware map. Linux rejects vmd ancestry.
These checks depend on the OS exposing the actual topology. Command timeouts
do not bound a blocked driver, metadata lookup or cancellation drain.
The package directory contains just the manifest and module. Keep the MIT
notice alongside the distribution in licenses/flashid/LICENSE.

## Provenance

The source is [DeSitterUniverse/ssd-flash-id 0.2.2](https://github.com/DeSitterUniverse/ssd-flash-id/tree/418812745c144897491e3e57c731cc0ac81dbe27),
commit `418812745c144897491e3e57c731cc0ac81dbe27`. Its README credits
[pseudolabel/ssd-flash-id](https://github.com/pseudolabel/ssd-flash-id/tree/6f2669eda74ad414669a57f16023a84b6c170ff2)
and VLO's SSD tools. The [original license](https://github.com/pseudolabel/ssd-flash-id/blob/6f2669eda74ad414669a57f16023a84b6c170ff2/LICENSE)
and [fork license](https://github.com/DeSitterUniverse/ssd-flash-id/blob/418812745c144897491e3e57c731cc0ac81dbe27/LICENSE)
are the same Git blob `14fac913ccf80234b1848540089a3bbcb6e5283d`.
Both state “Copyright (c) 2026” without a holder name. [LICENSE](LICENSE)
preserves that line and the MIT terms. The C++ adaptations credit pseudolabel
and DeSitterUniverse here. Rover's report adapter and test infrastructure
carry GPL-3.0-or-later.

| Reference under `src/` | Local source and scope |
|---|---|
| `ata.rs`, `nvme.rs`, `detect.rs`, firmware rules in `controllers/{smi_sata,rtl_sata}.rs` | [detect.cpp](detect.cpp) parses the standard Identify fields and collects candidate evidence. |
| `controllers/mod.rs` and the controller files below | [controllers/decode.cpp](controllers/decode.cpp) decodes saved responses only. |
| `nand_db.rs` | [nand_db.cpp](nand_db.cpp) contains the 18 manufacturer codes, 109 Micron/Intel/Spectek and 9 YMTC patterns, byte tables and bit rules. |
| CLI text in `main.rs` | [report.cpp](report.cpp) emits typed records through the [Rover report API](../../sdk/rover_plugin.h). |

The database has no independent upstream version. Its revision is the
0.2.2 commit above. Keep first-match order, offsets and lengths. Samsung's
unmasked extra entries precede the 0x7F mask. Toshiba/SanDisk uses 0x27.
Hynix uses the complete sixth byte. YMTC combines a generation rule and an
optional pattern. The cell and page columns are rule estimates, including
the general cell estimate for an unknown manufacturer. Unknown values stay
explicit. The reference page labels 2k, 4k, 8k and 16k are preserved.

## Capture contract

[flashid.h](flashid.h) accepts immutable byte spans. The caller chooses a
layout from the capture provenance. VIDs, model substrings and firmware
prefixes are hints only. A matching manufacturer byte cannot establish
the layout of an ATA device. Pages without a signature need an explicit
layout because equal-sized formats cannot be distinguished from bytes alone.
No result grants permission to issue a command.

Standard Identify is exactly 512 bytes for ATA or 4096 for NVMe. Only
ATA model and firmware strings are word-swapped. Serial numbers are omitted.
NVMe VID and SSVID are little endian. The standard firmware fields are
eight bytes. Longer reference prefixes are exercised using synthetic
normalized metadata. They cannot be read in full from those fields.
For competing families the first candidate follows the Rust metadata
priority and the other candidates remain visible with their evidence.

| Reference controller | Layout | Exact byte contract and validation |
|---|---|---|
| `smi.rs` | smi | 2048, 56 × 8 at 0x30. Require an SM22xx, SM25xx or SM83xx name at 0x1F0, bounded to 64 bytes. |
| `innogrit.rs` | innogrit | 4096, LE DID at 0x62E. IG5208/5216 use 32 × 6 at 0x548. IG5220/5236/5266 use 64 × 6 at 0x24E. Other DIDs fail. |
| `phison.rs` | phison, phison_banks | 4096 with PhIsOnNo. Seven possible embedded ID positions at 0x70 through 0xA0. The separate format appends eight 512-byte pages with the first 8 bytes per bank. |
| `rtl.rs` | rtl1, rtl2 | 512, 64 × 8, known manufacturer codes only. The variant comes from the recording. |
| `marvell.rs` | marvell | DM1140/DM1160 firmware page of 512 followed by 1024 bytes, first 64 × 8. |
| `maxio.rs` | maxio | 4096 with one recognized MAP model followed by all 64 × 512 pages, ordered by channel then CE. |
| `tenafe.rs` | tenafe | 4096, 32 × 8 at 0x50. |
| `ata_identify_fid.rs` | ata_identify | 512, 8 at 0x127 in wire order. Require the reference JEDEC subset and an explicitly labelled capture. |
| `smi_sata.rs` | smi_fid, smi_r1, smi_r5 | 512, one embedded 8-byte ID or a recorded table of 16 × 8. |
| `rtl_sata.rs` | rtl_sata, rtl_ext | 512, 8 × 8. |
| `sandforce.rs`, `yeestor.rs` | sandforce, yeestor | 512, 16 × 8. Yeestor checks its manufacturer subset at the first occupied slot. |
| `jm_sata.rs` | jm | 4096 with MAS1102 or MAS0902 signature. Read 32 lookup bytes at 0x474 or 0x450. Require one 512-byte page per non-FF entry in order and take 7 bytes per page. |

Offsets in reports refer to the complete supplied capture. All-zero and
all-FF IDs are skipped at their recorded width. Numbers refer to the source
table, including gaps. Embedded positions without a bank number display
“Not provided”. ID records count observations, never an inferred chip total.
The [differential tests](../../tests/plugin/flashid/README.md) document the
deliberate differences from upstream. Invalid layouts return RP_E_CORRUPT,
an empty result returns RP_E_UNSUPPORTED and a failed report must be discarded.
