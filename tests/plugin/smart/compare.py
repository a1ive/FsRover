"""Compare the two live GUI snapshots with bracketed, serial-free smartctl -j output."""
import argparse
import json
from pathlib import Path


def check(ok, field):
    if not ok:
        raise ValueError(f"mismatch: {field}")


def snapshot(path):
    lines = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()]
    return ({v[0]: v[1] for v in lines if len(v) == 2},
            {v[0]: v[1:] for v in lines if len(v) > 2})


def replay(folder, disk, ata, fields, rows):
    """Independent byte checks for the P5.4 pair and the legacy dialog's numeric format."""
    def sample(name, size):
        raw = (folder / name).read_bytes()
        check(len(raw) == size, name)
        return raw

    def le(raw):
        return int.from_bytes(raw, "little")

    path = folder / f"hd{disk}-cdi-0.tsv"
    check(path.read_bytes() == (folder / f"hd{disk}-cdi-1.tsv").read_bytes(), "CDI refresh")
    old, attrs = snapshot(path)
    check(all(old[k] == fields[k] for k in ("Model", "Firmware")), "CDI identity")
    capacity = int(fields["Capacity (bytes)" if ata else "Host capacity (bytes)"])
    check(old["Capacity"] == f"{capacity / 2**30:.1f} GB", "legacy host capacity display")
    check(old["Health"] == "1", "expected healthy reference disk")
    if ata:
        identity = sample("ata.id", 512)
        check(le(identity[200:208]) * 512 == capacity, "ATA 48-bit LBA, 512-byte sectors")
        check(sample("ata.status", 2) == b"\x4f\xc2" and fields["Drive status"] == "Passed", "ATA health")
        data, thresholds = sample("ata.data", 512), sample("ata.thr", 512)
        check(sum(data) % 256 == sum(thresholds) % 256 == 0, "ATA sector checksums")
        offsets = range(2, 362, 12)
        limits = {thresholds[i]: thresholds[i + 1] for i in offsets if thresholds[i]}
        raw = {}
        for i in offsets:
            key = data[i]
            if not key:
                continue
            row = rows[str(key)]
            name, numbers, status = attrs[f"{key:02X}"]
            raw[key] = le(data[i+5:i+11])
            values = [data[i+3], data[i+4], limits[key], raw[key]]
            check(values == list(map(int, numbers.split())) ==
                  [int(row[j]) for j in (1, 2, 3, 5)], name)
            check(status == "1" and row[4] == "OK", name)
        check(len(raw) == len(rows) == len(attrs), "ATA row count")
        temperature = raw[194] & 255
        if old["Model"] == "Netac SSD 512GB":
            check(int(old["Life"]) == raw[169] == 100, "CDI A9 remaining life")
            check([int(old[k]) for k in ("Reads", "Writes")] ==
                  [raw[i] // 32 for i in (242, 241)], "CDI F2/F1 in 32 MiB units")
    else:
        data = sample("nvme.data", 512)
        kelvin = le(data[1:3])
        temperature = kelvin - 273
        check([data[0], data[3], data[4], data[5]] ==
              [int(fields[k]) for k in ("Critical Warning", "Available Spare (%)",
                                        "Available Spare Threshold (%)", "Percentage Used")], "NVMe health")
        check(int(old["Life"]) == max(0, 100 - data[5]), "CDI remaining life")
        counts = [le(data[i:i+16]) for i in range(32, 192, 16)]
        check(counts == [int(row[0]) for row in rows.values()], "NVMe 128-bit counters")
        check([int(old[k]) for k in ("Reads", "Writes")] ==
              [v * 512000 // 2**30 for v in counts[:2]], "CDI whole GiB")
        for i, value in enumerate([data[0], kelvin, *data[3:6], *counts], 1):
            name, number, status = attrs[f"{i:02X}"]
            check(int(number) == value and status == "1", name)
    check(temperature == int(old["Temperature"]), "CDI sample temperature")
    print(f"PASS hd{disk} separate sample and legacy replay: {len(rows)} rows, {temperature} C")


def compare(root, disk, ata, with_replay):
    def reference(phase):
        path = root / f"hd{disk}-{phase}.json"
        ref = json.loads(path.read_text(encoding="utf-8-sig"))
        check("serial_number" not in ref, "serial redaction")
        check(ref["smartctl"]["version_info"] == "pre-8.0-667", "smartctl version")
        check(not ref["smartctl"]["exit_status"] & 7, "smartctl query")
        return ref

    before, after = reference("before"), reference("after")
    matched = True
    for step in (0, 1):
        path = root / "live" / f"hd{disk}-{step}.tsv"
        fields, rows = snapshot(path)
        check("Serial number" not in fields, "serial redaction")
        for ref in (before, after):
            check(fields["Model"] == ref["model_name"], "model")
            check(fields["Firmware"] == ref["firmware_version"], "firmware")
            check(int(fields["Capacity (bytes)" if ata else "Host capacity (bytes)"])
                  == ref["user_capacity"]["bytes"], "capacity")
        temps = [r["temperature"]["current"] for r in (before, after)]
        temp = int(fields["Temperature (°C)"].split()[-1])
        if not min(temps) <= temp <= max(temps):
            matched = False
            print(f"DIFF hd{disk} snapshot {step} temperature: {temp} C (reference {temps})")
        else:
            print(f"PASS hd{disk} snapshot {step} temperature: {temp} C (reference {temps})")
        if ata:
            for ref in (before, after):
                check((fields["Drive status"] == "Passed") == ref["smart_status"]["passed"], "status")
                attributes = ref["ata_smart_attributes"]["table"]
                check(len(rows) == len(attributes), "attribute count")
                for attr in attributes:
                    key = str(attr["id"])
                    name, current, worst, threshold, state, dec, hexval, raw, decoded = rows[key]
                    check(name == attr["name"], key)
                    check([int(current), int(worst), int(threshold)] ==
                          [attr[k] for k in ("value", "worst", "thresh")], key)
                    check(state.endswith({"": "OK", "now": "Failed now", "past": "Failed before"}
                                         [attr["when_failed"]]), key)
                    check(len(raw) == 12 and int(dec) == int(hexval, 16)
                          == int.from_bytes(bytes.fromhex(raw), "little"), key)
                    check(int(dec) == attr["raw"]["value"] and decoded == attr["raw"]["string"], key)
        else:
            counters = {
                "Data Units Read": "data_units_read",
                "Data Units Written": "data_units_written",
                "Host Read Commands": "host_reads",
                "Host Write Commands": "host_writes",
                "Controller Busy Time (minutes)": "controller_busy_time",
                "Power Cycles": "power_cycles",
                "Power On Hours": "power_on_hours",
                "Unsafe Shutdowns": "unsafe_shutdowns",
                "Media and Data Integrity Errors": "media_errors",
                "Error Information Log Entries": "num_err_log_entries",
            }
            check(rows.keys() == counters.keys(), "counter names")
            for ref in (before, after):
                health = ref["nvme_smart_health_information_log"]
                check((health["critical_warning"] == 0) == ref["smart_status"]["passed"], "NVMe status")
                check(health["nsid"] == -1 and "all namespaces" in fields["Scope"], "scope")
                for label in ("Critical Warning", "Available Spare (%)",
                              "Available Spare Threshold (%)", "Percentage Used"):
                    key = label.replace(" (%)", "").lower().replace(" ", "_")
                    check(int(fields[label].split()[-1]) == health[key], key)
                for label, key in counters.items():
                    dec, hexval, raw = rows[label]
                    check(len(raw) == 32 and int(dec) == int(hexval, 16)
                          == int.from_bytes(bytes.fromhex(raw), "little") == health[key], key)
                check(ref["host_reads"]["bytes_per_unit"] == ref["host_writes"]["bytes_per_unit"]
                      == 512000 and fields["Data unit"] == "1,000 × 512 bytes, rounded up", "data units")
        print(f"PASS hd{disk} snapshot {step}: identity, capacity, status and {len(rows)} rows")
        if with_replay and step == 0:
            replay(root / "live", disk, ata, fields, rows)
    return matched


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("sata", type=int)
    parser.add_argument("nvme", type=int)
    parser.add_argument("--replay", action="store_true", help="check the P5.4 pair against the raw and CDI samples")
    args = parser.parse_args()
    sata = compare(args.root, args.sata, True, args.replay)
    nvme = compare(args.root, args.nvme, False, args.replay)
    if not (sata and nvme):
        raise SystemExit("Live temperature outside reference interval. Review the DIFF lines.")
