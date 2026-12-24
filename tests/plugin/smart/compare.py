# SPDX-License-Identifier: GPL-3.0-or-later
"""Check GUI and CLI snapshots against bracketed smartctl reads and same-page replay."""
import argparse
import json
from pathlib import Path
import re


COUNTERS = {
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
HEALTH = ("Critical Warning", "Available Spare (%)", "Available Spare Threshold (%)", "Percentage Used")
THERMAL = {
    "Warning temperature time (minutes)": "warning_temp_time",
    "Critical temperature time (minutes)": "critical_comp_time",
    "Thermal management 1 transitions": "thermal_mgmt_temperature_1_transition_count",
    "Thermal management 2 transitions": "thermal_mgmt_temperature_2_transition_count",
    "Thermal management 1 time (seconds)": "thermal_mgmt_temperature_1_total_time",
    "Thermal management 2 time (seconds)": "thermal_mgmt_temperature_2_total_time",
}
SKYHAWK_COMPOSITES = (1, 7, 9, 195, 240)
SECTORS = {5: "reallocated sectors", 197: "pending sectors", 198: "offline uncorrectable sectors"}
LIFE = "Estimated life remaining (%)"


def check(ok, field):
    if not ok:
        raise ValueError(f"mismatch: {field}")


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def snapshot(path):
    if path.suffix == ".json":
        lines = []
        for r in load(path)["records"]:
            values = [v["value"] for v in r["values"]]
            if r["kind"] == "field":
                lines.append([r["label"], *values])
            elif r["kind"] == "row":
                lines.append(values)
    else:
        lines = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()]
    fields = {v[0]: v[1] for v in lines if len(v) == 2}
    rows = {v[0]: v[1:] for v in lines if len(v) > 2}
    check("Serial number" not in fields and len(rows) == sum(len(v) > 2 for v in lines), path.name)
    return fields, rows


def le(raw):
    return int.from_bytes(raw, "little")


def numeric(text):
    # The GUI can prefix a localized severity indicator.
    return int(text.split()[-1])


def raw_value(columns, width):
    dec, hexval, raw = columns
    check(len(raw) == len(hexval) == 2 * width and numeric(dec) == int(hexval, 16)
          == le(bytes.fromhex(raw)), "decimal/hex/wire bytes")
    return numeric(dec)


def ata_value(family, key, raw, decoded):
    """Reconstruct smartctl's r543210 only for presets that use the reserved byte."""
    if family != "Seagate SkyHawk" or key not in SKYHAWK_COMPOSITES:
        return raw
    if key in (1, 7, 195):
        hi, lo = map(int, decoded.split("/"))
    else:
        m = re.fullmatch(r"(\d+)h\+(\d{2})m\+(\d{2})\.(\d{3})s", decoded)
        check(m, "msec24hour32")
        lo, minutes, seconds, ms = map(int, m.groups())
        check(minutes < 60 and seconds < 60, "invalid time")
        hi = (minutes * 60 + seconds) * 1000 + ms
    value = (hi << 32) | lo
    check(0 <= lo < 2**32 and 0 <= hi < 2**24 and value % 2**48 == raw, f"ATA {key} composite")
    return value


def elapsed_ms(value):
    # Hours occupy the low 32 bits. The millisecond part resets each hour.
    return (value & 0xffffffff) * 3600000 + (value >> 32)


def ata_check(fields, rows, refs, matrix):
    tables = []
    for ref in refs:
        check(fields["Model family"] == ref.get("model_family", "Unknown (default attributes)"), "drive family")
        check(fields["Drive database"] == ref["smartctl"]["drive_database_version"]["string"], "drivedb")
        check((fields["Drive status"].split()[-1] == "Passed") == ref["smart_status"]["passed"], "status")
        attrs = ref["ata_smart_attributes"]["table"]
        tables.append({str(a["id"]): a for a in attrs})
        check(len(attrs) == len(rows) and rows.keys() == tables[-1].keys(), "ATA row IDs")
    for key, row in rows.items():
        name, current, worst, threshold, state, dec, hexval, raw, decoded = row
        a, b = (table[key] for table in tables)
        # A temperature change can update the normalized and raw readings
        # together. Require one complete matching observation, never a mix.
        if matrix and key in ("190", "194") and a != b:
            if (int(current), int(dec), decoded) == (b["value"], b["raw"]["value"], b["raw"]["string"]):
                a = b
            else:
                b = a
        for attr in (a, b):
            check(name == attr["name"] and [int(current), int(worst), int(threshold)] ==
                  [attr[k] for k in ("value", "worst", "thresh")], key)
            expected = {"": "OK", "now": "Failed now", "past": "Failed before"}[attr["when_failed"]]
            if expected == "OK" and int(key) in SECTORS and state.endswith("Caution (threshold OK)"):
                check(any(k.startswith(f"HDD caution {int(key):02X} ") for k in fields), key)
            else:
                check(state.endswith(expected), key)
        value = ata_value(fields["Model family"], int(key), raw_value((dec, hexval, raw), 6), decoded)
        first, last = a["raw"]["value"], b["raw"]["value"]
        skyhawk = fields["Model family"] == "Seagate SkyHawk" and int(key) in SKYHAWK_COMPOSITES
        if matrix and first != last and (skyhawk or int(key) in (193, 241, 242)):
            # Live counters can advance while the TAR extraction is running.
            if skyhawk and int(key) in (9, 240):
                first, value, last = map(elapsed_ms, (first, value, last))
            check(first <= value <= last, f"ATA {key}: {first} <= {value} <= {last}")
            if not skyhawk:
                check(str(value) == decoded, f"ATA {key} changed decoder")
        else:
            check(first == value == last and a["raw"]["string"] == decoded == b["raw"]["string"], key)


def gib(value):
    hundredths = (value * 512000 * 100 + 2**29) // 2**30
    return f"{hundredths // 100}.{hundredths % 100:02}"


def legacy_capacity(size):
    if size < 1024:
        return f"{size} B"
    for unit in ("KB", "MB", "GB", "TB", "PB"):
        size /= 1024
        if size < 1024 or unit == "PB":
            return f"{size:.1f} {unit}"


def nvme_check(fields, rows, refs, matrix):
    health = [ref["nvme_smart_health_information_log"] for ref in refs]
    for ref, log in zip(refs, health):
        check((log["critical_warning"] == 0) == ref["smart_status"]["passed"], "NVMe status")
        check(log["nsid"] == -1 and "all namespaces" in fields["Scope"], "scope")
        for label in HEALTH:
            key = label.replace(" (%)", "").lower().replace(" ", "_")
            check(numeric(fields[label]) == log[key], key)
        check(ref["host_reads"]["bytes_per_unit"] == ref["host_writes"]["bytes_per_unit"]
              == 512000 and fields["Data unit"] == "1,000 × 512 bytes, rounded up", "data units")
    check(rows.keys() == COUNTERS.keys(), "counter names")
    for label, key in COUNTERS.items():
        value = raw_value(rows[label], 16)
        first, last = (log[key] for log in health)
        check(first <= value <= last if matrix else first == value == last, label)
    if not matrix and "Temperature (raw K)" not in fields:
        return []  # Original P5.2 and P5.4 fixtures.
    check(int(fields["Temperature (raw K)"]) - 273 == numeric(fields["Temperature (°C)"]), "kelvin")
    for label, counter in (("Data read (GiB)", "Data Units Read"), ("Data written (GiB)", "Data Units Written")):
        check(fields[label] == gib(int(rows[counter][0])), label)
    for label, key in THERMAL.items():
        first, last = (log.get(key, 0) for log in health)
        check(first <= int(fields[label]) <= last, label)
    differences = []
    for i in range(8):
        name = f"Temperature sensor {i + 1}"
        readings = [(log.get("temperature_sensors", []) + [None] * 8)[i] for log in health]
        if readings == [None, None]:
            check(name + " (°C)" not in fields and name + " (raw K)" not in fields, name)
        else:
            k = int(fields[name + " (raw K)"])
            check(None not in readings and fields[name + " (°C)"] ==
                  ("Unknown" if k == 65535 else str(k - 273)), name)
            if not min(readings) <= k - 273 <= max(readings):
                differences.append(f"{name}: {k - 273} C vs {readings}")
    return differences


def advisories(path, fields, rows, ref):
    """Validate new reports separately from archived pre-advisory captures."""
    warnings = {}
    life = source = None
    if ref["device"]["protocol"] == "NVMe":
        life = max(0, 100 - numeric(fields["Percentage Used"]))
        source = "NVMe"
    elif 1024 < ref.get("rotation_rate", 0) < 65535:
        for key, label in SECTORS.items():
            if str(key) not in rows:
                continue
            row = rows[str(key)]
            raw = bytes.fromhex(row[7])
            count = le(raw[:2])
            warn = count != 0 and raw[:4] != b"\xff" * 4
            check(("Caution" in row[4]) == warn, f"{key:02X} caution row")
            if warn:
                warnings[f"HDD caution {key:02X} ({label})"] = count
    elif ref.get("rotation_rate") == 0:
        if (fields["Model"], fields["Firmware"]) == ("Netac SSD 512GB", "U0330A0"):
            life, source = int(rows["169"][5]) & 255, "A9 raw byte 0"
        elif fields["Model family"] == "Samsung based SSDs" and fields["Model"].startswith("Samsung SSD "):
            life, source = int(rows["177"][1]), "B1 normalized current"
        elif fields["Model family"] == "Crucial/Micron Client SSDs":
            life, source = int(rows["202"][1]), "CA normalized current"
    check({k: numeric(v) for k, v in fields.items() if k.startswith("HDD caution")} == warnings, "HDD cautions")
    if life is not None:
        check(numeric(fields[LIFE]) == life and source in fields["Life estimate source"], "life estimate")
    else:
        check(LIFE not in fields and "Life estimate source" not in fields, "unexpected life estimate")
    if path.suffix == ".json":
        for record in load(path)["records"]:
            label = record["label"]
            if label in warnings or label == LIFE:
                expected = "warning" if label in warnings or life <= 10 else "normal"
                check(record["values"][0]["severity"] == expected, label)
            if record["kind"] == "row" and len(record["values"]) == 10:
                state = record["values"][5]
                if "Caution" in state["value"]:
                    check(state["severity"] == "warning", "ATA caution severity")


def replay(folder, disk, ata, fields, rows):
    """Compare the two offline decoders with little-endian fields from the same pages."""
    def sample(name, size=512):
        raw = (folder / name).read_bytes()
        check(len(raw) == size, name)
        return raw

    path = folder / f"hd{disk}-cdi-0.tsv"
    check(path.read_bytes() == (folder / f"hd{disk}-cdi-1.tsv").read_bytes(), "CDI refresh")
    old, attrs = snapshot(path)
    check(all(old[k] == fields[k] for k in ("Model", "Firmware")), "CDI identity")
    capacity = int(fields["Capacity (bytes)" if ata else "Host capacity (bytes)"])
    check(old["Capacity"] == legacy_capacity(capacity), "legacy host capacity display")
    cautions = []
    if ata:
        identity = sample("ata.id")
        check(le(identity[200:208]) * 512 == capacity, "ATA 48-bit LBA, 512-byte sectors")
        check(sample("ata.status", 2) == b"\x4f\xc2" and fields["Drive status"] == "Passed", "ATA health")
        data, thresholds = sample("ata.data"), sample("ata.thr")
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
            if fields["Model family"] == "Seagate SkyHawk" and key in SKYHAWK_COMPOSITES:
                check(ata_value(fields["Model family"], key, raw[key], row[-1]) == le(data[i+5:i+12]),
                      f"ATA {key} reserved byte")
            if (status == "2" and key in SECTORS and 1024 < le(identity[434:436]) < 65535
                    and raw[key] & 0xffff and raw[key] & 0xffffffff != 0xffffffff):
                cautions.append(f"{key:02X}={raw[key] & 0xffff}")
                check(row[4] in ("OK", "Caution (threshold OK)"), name)
            else:
                check(status == "1" and row[4] == "OK", name)
        check(len(raw) == len(rows) == len(attrs), "ATA row count")
        temperature = raw[194] & 255
        if old["Model"] == "Netac SSD 512GB":
            check(int(old["Life"]) == raw[169] & 255, "CDI A9 remaining life")
            check([int(old[k]) for k in ("Reads", "Writes")] ==
                  [raw[i] // 32 for i in (242, 241)], "CDI F2/F1 in 32 MiB units")
    else:
        data = sample("nvme.data")
        kelvin = le(data[1:3])
        temperature = kelvin - 273
        check([data[0], data[3], data[4], data[5]] == [numeric(fields[k]) for k in HEALTH], "NVMe health")
        check(int(old["Life"]) == max(0, 100 - data[5]), "CDI remaining life")
        counts = [le(data[i:i+16]) for i in range(32, 192, 16)]
        check(counts == [raw_value(rows[k], 16) for k in COUNTERS], "NVMe 128-bit counters")
        check([int(old[k]) for k in ("Reads", "Writes")] ==
              [v * 512000 // 2**30 for v in counts[:2]], "CDI whole GiB")
        times = [le(data[i:i+4]) for i in (192, 196, 216, 220, 224, 228)]
        sensors = [le(data[i:i+2]) for i in range(200, 216, 2)]
        if "Temperature (raw K)" in fields:
            check(int(fields["Temperature (raw K)"]) == kelvin, "log 02 kelvin")
            check([int(fields[k]) for k in THERMAL] == times, "thermal counters")
            for i, k in enumerate(sensors, 1):
                check(int(fields.get(f"Temperature sensor {i} (raw K)", 0)) == k, f"sensor {i}")
        for i, value in enumerate([data[0], kelvin, *data[3:6], *counts, *times[:2], *sensors, *times[2:]], 1):
            if i > 15 and not value and f"{i:02X}" not in attrs:
                continue
            name, number, status = attrs[f"{i:02X}"]
            check(int(number) == value and status == "1", name)
    check(old["Health"] == ("2" if cautions else "1"), "CDI health")
    if LIFE in fields:
        check(int(fields[LIFE]) == int(old["Life"]), "CDI life")
    if cautions:
        result = "PASS" if any(k.startswith("HDD caution") for k in fields) else "DIFF"
        print(f"{result} hd{disk} CDI caution {', '.join(cautions)}, ATA status Passed and normalized threshold OK")
    check(temperature == int(old["Temperature"]), "CDI sample temperature")
    print(f"PASS hd{disk} separate sample and legacy replay: {len(rows)} rows, {temperature} C")


def compare(root, disk, ata, with_replay=False, pair=None, check_advisories=False):
    matrix = pair is not None
    dest = root / f"hd{disk}" if matrix else root / "live"
    refs = []
    for phase in ("before", "after"):
        ref = load(dest / f"{phase}.json" if matrix else root / f"hd{disk}-{phase}.json")
        check("serial_number" not in ref, "serial redaction")
        check(ref["smartctl"]["version_info"] == "pre-8.0-667", "smartctl version")
        check(not ref["smartctl"]["exit_status"] & 7, "smartctl query")
        refs.append(ref)
    matched = True
    paths = [dest / f"hd{disk}-{step}.tsv" for step in (0, 1)]
    if matrix:
        prefix = "ata" if ata else "nvme"
        paths.extend([dest / "cli.json", pair / f"{prefix}-replay.json"])
    for path in paths:
        fields, rows = snapshot(path)
        for ref in refs:
            check(fields["Model"] == ref["model_name"], "model")
            check(fields["Firmware"] == ref["firmware_version"], "firmware")
            check(int(fields["Capacity (bytes)" if ata else "Host capacity (bytes)"])
                  == ref["user_capacity"]["bytes"], "capacity")
        temps = [r["temperature"]["current"] for r in refs]
        temp = numeric(fields["Temperature (°C)"])
        if min(temps) <= temp <= max(temps):
            print(f"PASS hd{disk} {path.name} temperature: {temp} C (reference {temps})")
        else:
            matched = False
            print(f"DIFF hd{disk} {path.name} temperature: {temp} C (reference {temps})")
        if ata:
            ata_check(fields, rows, refs, matrix)
        else:
            for diff in nvme_check(fields, rows, refs, matrix):
                matched = False
                print(f"DIFF hd{disk} {path.name} {diff}")
        if check_advisories:
            advisories(path, fields, rows, refs[0])
            print(f"PASS hd{disk} {path.name} sector warnings and endurance rules")
        print(f"PASS hd{disk} {path.name}: identity, capacity, status and {len(rows)} rows")
        if matrix and path == paths[-1]:
            replay(pair, disk, ata, fields, rows)
        elif not matrix and with_replay and path == paths[0]:
            replay(dest, disk, ata, fields, rows)
    return matched


def matrix_compare(root, check_advisories=False):
    from replay import pairs
    seen = set()
    passed = True
    for pair, a, b in pairs(root):
        for d in (a, b):
            n = d["number"]
            if n in seen:
                continue
            seen.add(n)
            try:
                dest = root / f"hd{n}"
                ata = d["bus"] == "sata"
                dev = f"/dev/sd{chr(97 + n)}:a" if ata else f"/dev/pd{n}"
                for phase in ("before", "after"):
                    ref = load(dest / f"{phase}.json")
                    check(ref["smartctl"]["argv"][1:] ==
                          ["-q", "noserial", "-j", "-i", "-H", "-A", "-d", "ata" if ata else "nvme", dev],
                          "smartctl arguments")
                    check(ref["device"]["name"] == dev and ref["device"]["protocol"] == ("ATA" if ata else "NVMe"),
                          "smartctl target")
                    check((ref["model_name"], ref["firmware_version"], ref["user_capacity"]["bytes"]) ==
                          (d["model"], d["firmware"], d["size"]), "planned device")
                for ext in (("ata.id", "ata.status", "ata.data", "ata.thr") if ata else ("nvme.id", "nvme.data")):
                    check((dest / ext).read_bytes() == (pair / ext).read_bytes(), f"replay source {ext}")
                passed &= compare(root, n, ata, pair=pair, check_advisories=check_advisories)
            except (OSError, KeyError, ValueError, IndexError) as e:
                print(f"FAIL hd{n}: {e}")
                passed = False
    print(f"Checked {len(seen)} disks")
    return passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("sata", type=int, nargs="?")
    parser.add_argument("nvme", type=int, nargs="?")
    parser.add_argument("--matrix", action="store_true", help="check all matrix.ps1 + replay.py results")
    parser.add_argument("--advisories", action="store_true", help="require HDD warnings and SSD endurance fields")
    parser.add_argument("--replay", action="store_true", help="check the original pair against raw and CDI samples")
    args = parser.parse_args()
    if args.matrix:
        if args.sata is not None or args.replay:
            parser.error("--matrix uses the disks in plan.json and includes replay")
        if not matrix_compare(args.root, args.advisories):
            raise SystemExit("Review FAIL and DIFF lines.")
    else:
        if args.nvme is None:
            parser.error("provide SATA and NVMe numbers or --matrix")
        sata = compare(args.root, args.sata, True, args.replay, check_advisories=args.advisories)
        nvme = compare(args.root, args.nvme, False, args.replay, check_advisories=args.advisories)
        if not (sata and nvme):
            raise SystemExit("Live temperature outside reference interval. Review the DIFF lines.")
