"""Compare the two live GUI snapshots with bracketed, serial-free smartctl -j output."""
import argparse
import json
from pathlib import Path


def check(ok, field):
    if not ok:
        raise ValueError(f"mismatch: {field}")


def compare(root, disk, ata):
    def reference(phase):
        path = root / f"hd{disk}-{phase}.json"
        ref = json.loads(path.read_text(encoding="utf-8-sig"))
        check("serial_number" not in ref, "serial redaction")
        check(ref["smartctl"]["version_info"] == "pre-8.0-667", "smartctl version")
        check(not ref["smartctl"]["exit_status"] & 7, "smartctl query")
        return ref

    before, after = reference("before"), reference("after")
    for step in (0, 1):
        path = root / "live" / f"hd{disk}-{step}.tsv"
        lines = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()]
        fields = {v[0]: v[1] for v in lines if len(v) == 2}
        rows = {v[0]: v[1:] for v in lines if len(v) > 2}
        check("Serial number" not in fields, "serial redaction")
        for ref in (before, after):
            check(fields["Model"] == ref["model_name"], "model")
            check(fields["Firmware"] == ref["firmware_version"], "firmware")
            check(int(fields["Capacity (bytes)" if ata else "Host capacity (bytes)"])
                  == ref["user_capacity"]["bytes"], "capacity")
        temps = [r["temperature"]["current"] for r in (before, after)]
        temp = int(fields["Temperature (°C)"].split()[-1])
        check(min(temps) <= temp <= max(temps), "temperature")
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
        print(f"PASS hd{disk} snapshot {step}: {len(rows)} rows, {temp} C (reference {temps})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("sata", type=int)
    parser.add_argument("nvme", type=int)
    args = parser.parse_args()
    compare(args.root, args.sata, True)
    compare(args.root, args.nvme, False)
