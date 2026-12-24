# SDK 1.2 compatibility

## Native versions

A cell gives the highest version that can be selected if the plugin
implements it. The column is the **minimum** declared in `plugin.json`.
Registration also requires a common implementation and all mandatory fields.

| Host maximum | Requires 1.0 | Requires 1.1 | Requires 1.2 |
|---|---|---|---|
| 1.0 | 1.0 | Reject | Reject |
| 1.1 | 1.1 | 1.1 | Reject |
| 1.2 | 1.2 | 1.2 | 1.2 |

A plugin implementing only 1.0 selects 1.0 in every row. Different majors
are incompatible. Schema 1 is common to these versions. Package version
strings and application release tags do not participate in negotiation.

| Feature | First ABI | Required checks |
|---|---|---|
| Inspector, paged bitmap Viewer, DeviceTool | 1.0 | Handler through `device_tool` and the matching table |
| Web Viewer | 1.1 | Handler through `web_viewer` and Web table through `close` |
| Linux block locator | 1.2 | Complete `rp_device_info` tail, `RP_LOC_BLOCK` and nonzero disk sequence |

## Binary targets

Build for the host process. Changing OS, architecture or platform ABI
requires a separate binary. All listed targets are little-endian. The ZIP
contains measured sizes, alignment, offsets and export names in
`baseline/<target>.json`. Layouts are per target even where numbers agree.

| Manifest target | Native format | Reference compiler | Regression coverage |
|---|---|---|---|
| `windows-x86` | PE32, x86 | MSVC | Layout, exports, runtime |
| `windows-x64` | PE32+, x64 | MSVC | Layout, exports, runtime |
| `windows-arm64` | PE32+, ARM64 | MSVC | Layout and exports on x64 builders |
| `linux-x64` | ELF64, x86-64 | GCC | Layout, exports, runtime |

Runtime regression exercises archived SDK test modules and current builds
against callers compiled with historical and current headers. It also runs
the example with the product parser. This coverage excludes historical
complete applications and physical device qualification. OS versions,
runtime dependencies and package trust must be checked separately.

## Current product policy

All listed frontends offer 1.2. A successful ABI negotiation does not
guarantee a menu entry or a particular service.

| Frontend | File handlers | Package policy |
|---|---|---|
| Windows FsRover | Inspector, bitmap Viewer, Web Viewer | Local trusted file packages may be enabled without elevation. Elevated sessions require build-time pins. |
| Windows CliRover and LinuxRover | Inspector | Build-time pins only |
| Linux x64 GtkRover | Inspector, bitmap Viewer when built | Build-time pins only |

Device diagnostics depend on a separately approved package, build options,
permissions and an eligible whole disk. Windows supplies the 1.0 device
prefix. Linux may supply the 1.2 block locator. Neither implies a generic
query service. Windows Web Viewer requires a compatible WebView2 Runtime.
Shell Preview is a Windows host feature outside this SDK.
