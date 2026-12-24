# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn the checked-in measurements into compile-time checks, including for cross builds."""
import json
from pathlib import Path
import sys


def generate(target, dest):
    path = Path(__file__).parent / "baseline" / (target + ".json")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["target"] != target:
        raise SystemExit(f"Unexpected target in {path}")
    lines = []
    for name, spec in data["structures"].items():
        lines.append(f"ABI_STRUCT ({name}, {spec['size']}, {spec['align']});")
        for field, (offset, size) in spec["fields"].items():
            lines.append(f"ABI_OFFSET ({name}, {field}, {offset}, {size});")
    dest.write_text("\n".join(lines) + "\n", encoding="ascii")


if __name__ == "__main__":
    generate(sys.argv[1], Path(sys.argv[2]))
