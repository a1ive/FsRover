# Plugin SDK changes

## 1.2 freeze · 2026-12-24

First stable contract for the native 1.x prefixes and manifest schema 1.
The freeze adds no fields, entry points or numeric assignments to the
1.2 layout. Existing conforming 1.0 and 1.1 modules keep their prefixes.

- The SDK pins the packing limit at 8 and restores the caller's packing.
  It defines `RP_ABI_CURRENT`, versioned prefix lengths, `RP_SUPPORTS`,
  `RP_HAS` and `RP_VALID_OUTPUT` (`a2df233`).
- Four target baselines and archived test modules guard the contract
  (`2e2257e`). The public archive adds the C Inspector example and guides.
- Manifest schema 1 has its own [compatibility rules](MANIFEST.md).
  A product update does not by itself change the ABI or schema.

## Development history

| ABI | Header revision | Introduced |
|---|---|---|
| 1.2 | `5e19058` | Optional Linux locator at the end of `rp_device_info` |
| 1.1 | `7351ee3` | Web resource tables and the `rp_handler.web_viewer` tail |
| 1.0 | `f423226` | Single entry, jobs, streams, reports, Inspector, paged bitmap Viewer and DeviceTool |

For subsequent changes, document required versions, supported targets and
migration steps. Retain released binaries and test old and new callers
before shipping. Incompatible changes require a new major ABI.
