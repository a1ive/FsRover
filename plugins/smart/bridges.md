# USB bridge review for P5.3

No USB bridge is approved for live queries. This review covers the
[fixed smartmontools revision](README.rover.md), including drivedb 8.0/6381.
The IDs and revision examples below come from that checkout. No enclosure
or firmware image was available for hardware qualification. USB bcdDevice
is a descriptor value. It cannot establish the running firmware or which
drive, namespace or port would receive a command.

## Selection and identity

- [Windows](../../common/plugin/windows_disk.h) checks the storage descriptor
  on the host metadata handle before loading the module and again on the
  module's handle. For SCSI/SAS the storage adapter must report the same
  bus. USB, RAID, missing adapter evidence or conflicting results stop the
  operation. The device number, GUID, DOS mapping and selection checks
  still apply. A controller that conceals the underlying transport cannot
  be identified reliably from these descriptors alone.
- [Linux](../../common/plugin/linux_block.cpp) resolves the selected sysfs
  path and rejects USB ancestors even when the host reports SCSI or ATA.
  A SCSI target needs a host and target path. SAS also needs an end device.
  The plugin checks these before opening the block node. The disk sequence
  and NVMe namespace checks still apply.
- [The plugin](device.cpp) accepts only direct bus names. It has no bridge
  factory, RAID member selector, arbitrary port number or protocol fallback.
  The upstream [USB lookup](third_party/smartmontools/lib/knowndrives.cpp#L314)
  may return a generic or ambiguous match. Only the offline checks below
  use it. The [mixed SAT/NVMe autodetection](third_party/smartmontools/lib/scsinvme.cpp#L64)
  can try both protocols and is excluded.

## Reviewed combinations

| Bridge and downstream protocol | VID:PID and bcdDevice (hex) | Evidence and disposition |
|---|---|---|
| [JMicron JMS539, SATA](third_party/smartmontools/drivedb/drivedb.h#L7100) | 152d:0539, 0100 / 0205 / 2803 | The 1.00 entry records disconnects with usbjmicron. 2.05 suggests SAT. 28.03 can include a port multiplier. No generic match or port probing. |
| [Realtek RTL9201, SATA](third_party/smartmontools/drivedb/drivedb.h#L6842) | 0bda:9201, f200 | SAT-16 replay only. The upstream entry does not restrict revision. |
| [ASMedia ASM1352R, dual SATA](third_party/smartmontools/lib/scsiata.cpp#L322) | 174c:1356, 0100, FW 161028_B5_1C_E3 | Upstream describes reserved protocol values for port selection and excludes non-data SMART status. Reject. |
| [ASMedia ASM2362, NVMe](third_party/smartmontools/drivedb/drivedb.h#L6375) | 04e8:61fd, 0100 / 0005 | Samsung T9 uses E6. The same ID with 0005 is a card reader that can disconnect on E6. Replay only for the T9 translation. |
| [Realtek RTL9210, NVMe](third_party/smartmontools/drivedb/drivedb.h#L6848) | 0bda:9210, 2100 | E4 replay only. Log reads beyond 512 bytes risk stale data. The nearby RTL9211/9220 entries also describe SATA variants. |
| [JMicron JMS581 and JMS583](third_party/smartmontools/drivedb/drivedb.h#L7149) | 152d:0581, 4204 / 8204 and 152d:0583, 0205 / 0213 | JMS581 can time out on the wrong protocol. The 0583 ID covers SATA adapters and NVMe bridges. Misrouting can issue ATA hardware reset. The [NVMe tunnel](third_party/smartmontools/lib/scsinvme.cpp#L281) starts with a data-out command block. Never instantiate or replay this tunnel. |
| [JMB39x RAID](third_party/smartmontools/lib/dev_jmb39x_raid.cpp#L494) | All revisions | Opening writes four wakeup sectors. The protocol writes request sectors and may restore data on close. Exclude before any factory or open call. |

## Offline command record

[bridges.cpp](../../tests/plugin/smart/bridges.cpp) runs only in smartdb.
The actual upstream [SAT](third_party/smartmontools/lib/scsiata.cpp#L277),
[ASMedia](third_party/smartmontools/lib/scsinvme.cpp#L137) and
[Realtek](third_party/smartmontools/lib/scsinvme.cpp#L433) translators
receive an in-memory SCSI target and fixed operations. Every CDB is checked
byte for byte including its zero padding, transfer direction and length.
Any extra command, including on open or close, fails the test. The mock
returns an ATA status descriptor or a marker buffer. Decoding of actual
field layouts is tested separately by [protocol replay](../../tests/plugin/smart/protocols.cpp).

| Translation | Ordered requests | Direction and bytes |
|---|---|---|
| SAT-16 (85) | IDENTIFY EC, STATUS B0/DA, DATA B0/D0, THRESHOLDS B0/D1 | IN 512, NONE 0, IN 512, IN 512 |
| ASMedia (E6) | Controller Identify 06/01, Get Log 02/02 | IN 4096, IN 512 |
| Realtek (E4) | Controller Identify 06/01, Get Log 02/02 | IN 4096, IN 512 |

The executable prints the full CDBs. These are memory traces only.
Before enabling any combination, independently establish the bridge
firmware, unique downstream target and side effects of the full sequence
on that hardware, including errors, removal and close. Keep other
revisions and mappings denied.
