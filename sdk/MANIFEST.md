# FsRover manifest schema 1

`plugin.json` describes one native module before it is loaded. Schema 1 is
frozen independently of the native ABI. Existing fields keep their types,
meaning and defaults. Readers ignore unknown optional properties. A change
requiring old readers to interpret a field differently or understand a new
required property needs a new schema number. Never rely on an ignored field
to enforce a restriction.

Put the manifest and module directly in one package directory under
`plugins/` beside the executable. Use UTF-8 JSON without a BOM, at most
65,536 bytes. The root object is at depth zero and the maximum value depth
is 23. Keys must be unique within each object after decoding escapes. Do
not use NUL or unpaired surrogates. All strings specified below are
nonempty. Integers use decimal integer tokens without fractions or exponents.

```json
{
  "schema": 1,
  "id": "org.example.prefix",
  "name": "Prefix Inspector",
  "version": "1.0.0",
  "target": "windows-x64",
  "module": "prefix.dll",
  "abi": { "major": 1, "min_minor": 0 },
  "handlers": [
    { "id": "bytes", "name": "First 16 bytes", "kind": "inspector" }
  ]
}
```

## Required package fields

| Key | Contract |
|---|---|
| `schema` | Integer 1. Unknown schemas are rejected. |
| `id` | Globally unique ID. Package and handler IDs match `[a-z0-9._-]{1,128}` in full. |
| `name` | Display name. |
| `version` | Plugin release string. Compared literally with the native descriptor. |
| `target` | Host process target from the [matrix](COMPATIBILITY.md). |
| `module` | Local filename of 1–255 ASCII letters, digits, dots, underscores or hyphens. No leading dot. Ends in `.dll` on Windows or `.so` on Linux, ignoring ASCII case. |
| `abi` | Object with integer `major` (1) and `min_minor` (0, 1 or 2 for SDK 1.2). The host must support the minimum before loading. |
| `handlers` | Array of 1–64 handler objects. |

## Handler fields

Every handler requires an `id` unique in the module, a display `name` and a
`kind`. Kinds are `inspector`, `viewer`, `device_tool` and `web_viewer`.
A module with a `web_viewer` must declare `min_minor` of at least 1. Use 2
when the Linux block locator is required. The optional integer `priority`
ranges from −100 to 100 and defaults to zero.

File handlers can supply either or both of these arrays, empty by default.

- `extensions` contains suffixes starting with a dot, such as `[".jpg", ".jpeg"]`.
  Comparison ignores ASCII case.
- `signatures` contains at most 16 objects such as `{"offset": 0, "hex": "FFD8FF"}`.
  Each requires an integer byte offset from 0 to 65,535 and an even number
  of hexadecimal digits without separators. The last byte must be within
  the first 65,536 logical bytes. A short prefix cannot match missing bytes.

A matching suffix or any matching signature is a candidate hint. Empty
lists allow manual selection of generic handlers. Validate the content
during execution. Menu ordering and automatic selection are host policy.

A `device_tool` requires `"device_kinds": ["physical"]`. Optional `buses`
lists lowercase bus names such as `["nvme", "sata"]`. An omitted or empty
list imposes no bus restriction. With a nonempty list the host must confirm
an exact match before running the handler. A different or unknown bus
returns `RP_E_UNSUPPORTED`. Metadata cannot grant device access.

Registration checks the plugin ID, version, capability mask, handler count
and complete set of handler ID/kind pairs against the descriptors. The mask
is the bitwise OR of the corresponding `RP_CAP_*` bits. Use stable IDs for
identity and keep display labels separate.
