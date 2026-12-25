"""Audit the standalone package using the same platform checks as SMART."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "smart"))
from check import audit, require

folder, target = sys.argv[1:]
package = Path(folder) / "plugins/flashid"
windows = target.startswith("windows-")
filename = "flashid.dll" if windows else "flashid.so"
require({p.name for p in package.iterdir()} == {"plugin.json", filename}, "unexpected files")
require(json.loads((package / "plugin.json").read_text()) == {
    "schema": 1, "id": "org.fsrover.flashid", "name": "SSD Flash ID", "version": "0.1.0",
    "target": target, "module": filename, "abi": {"major": 1, "min_minor": 0 if windows else 2},
    "handlers": [{"id": "identify", "name": "SSD Flash ID", "kind": "device_tool",
                  "device_kinds": ["physical"]}],
}, "bad manifest")
require(0 < (package / filename).stat().st_size <= 16 * 1024 * 1024, "module size")
audit(package / filename, target)
