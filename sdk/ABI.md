# Native plugin ABI 1.2

[rover_plugin.h](rover_plugin.h) defines the binary interface. This contract
freezes the existing 1.x prefixes, numeric values, signatures, calling
conventions, ownership and threading rules on each [target](COMPATIBILITY.md).
Within 1.x, extensions must be optional and preserve old behavior. Append
fields only at a versioned tail. Never move or repurpose a field, enlarge
an embedded union or change an existing array stride. A new mandatory
behavior or incompatible layout requires a new major. Host internals,
parser IPC, packaging policy and GUI behavior are outside the ABI.
[Manifest schema 1](MANIFEST.md) is independently versioned.

## Entry and negotiation

Define `RP_BUILD_PLUGIN` before including the header. Export only the C
symbol `rover_plugin_init`, undecorated even on x86. Use `RP_CALL` on
every callback (Windows `__cdecl`). Use native byte order and the header's
8-byte packing limit. Keep objects aligned. Strings are NUL-terminated
UTF-8 unless a byte count is specified. Keep exceptions, C++ objects,
CRT handles and allocator ownership within their originating module.

1. The high and low 16 bits of a version encode major and minor. The host
   passes its maximum in the entry argument, host table and zero-initialized
   plugin output with capacity. Select the highest mutually implemented
   version at or above the manifest minimum. Return `RP_E_ABI` if none.
2. An input's `struct_size` is the available byte count. Check the selected
   ABI and `RP_HAS(pointer, type, field, minimum)`, then check any function
   pointer before calling. A table can advertise an earlier version or a
   newer same-major tail. Ignore unknown tails. Use side-effect-free macro
   arguments. Optional services can be absent during enumeration.
3. For an output, the caller clears storage and supplies capacity and the
   maximum accepted version. For Web and bitmap calls take the lower of
   the selected and table versions. The callee writes only complete fields
   within both limits and returns actual valid bytes and version. Use
   `RP_END` or a versioned prefix. Never overwrite a caller's unknown tail.
   After offering a full object use `RP_VALID_OUTPUT`. For smaller storage
   also enforce the actual offered capacity. Tail padding conveys no fields.

For example, the 1.0 handler ends at `device_tool` even when null. A 1.1
Web resource needs 36 valid bytes through `flags`. An old 64-bit device
object may occupy 56 bytes with only 52 valid bytes. Its padding cannot
establish the presence of a 1.2 locator.

## Registration and lifetime

- Keep initialization and zero-based `get_handler` enumeration free of file
  and device I/O. Supply one matching function table per handler, with
  all required callbacks. `probe` is optional for files and absent for
  DeviceTool. Keep descriptors, strings and tables immutable until shutdown.
- The host keeps its API and service tables alive through `shutdown`.
  On initialization failure the plugin rolls back its own allocations.
  After success the host calls the verified shutdown once, including on
  later registration failure. The host cannot call a malformed shutdown
  pointer. Release plugin state in the plugin.
- Use only the host's serialized callback context. Do not reenter the host
  to launch tasks, call GRUB, or issue host I/O on private threads. Do not
  assume a stable OS thread or process across sessions. Borrow a job only
  for its current call. Poll `cancelled` between blocks, return
  `RP_E_CANCELLED` on cancellation and use `RP_UNKNOWN` for unknown totals.
  The host copies `error` text. The returned status determines success.
- `RP_OK` is success. Discard outputs on failure. Distinguish unsupported
  input, corruption, I/O errors, cancellation and resource limits. Convert
  exceptions to a status before crossing the boundary.

## Files and reports

The display name is metadata. All offsets refer to the logical file.
`probe` borrows metadata and a prefix for the call and performs no I/O.
On success, score zero rejects the input and 1–100 indicates confidence.

Borrow a stream during `inspect` or `open`. Its name lives with the stream.
Balance Inspector retains before returning. A viewer needing later reads
must `retain` during open and `release` on rollback or close. Retention
never extends a job. Use one read at a time. Read sequentially from zero
unless `RP_STREAM_RANDOM` is present. `RP_STREAM_SLOW_SEEK` signals high
seek cost. Size may be `RP_UNKNOWN`.

Respect the positive `max_read` and check offset plus length for overflow.
`read_at` requires `got`. Zero-length reads succeed with zero bytes. For
nonempty requests, advance by the actual count even on short reads. Zero
bytes on success means EOF. On failure clear `got` and discard the buffer.

Reports start at an implicit root. Pair groups and tables, use one cell
per column and propagate failures. Inputs are copied before return. Only
successful, balanced, uncancelled reports are published. `RP_SIZE` uses
`u64` bytes, `RP_TIME` uses `i64` UTC seconds since the Unix epoch and
`RP_F64` must be finite. `RP_RANGE` denotes a half-open logical byte
interval within the file. Severity is independent of type.

## Viewers and devices

A successful open returns a non-null session with exactly one close.
On failure clear the handle and release partial state. Stop reading on
close. All caller buffers are borrowed for the call.

- **Bitmap** uses a fixed positive page count and zero-based pages. Report
  finite positive dimensions in points after intrinsic rotation. Pixel
  extents are `ceil(points * dpi / 72)`. Fill only the requested rectangle
  from the top left in top-down premultiplied sRGB BGRA8. Validate bounds,
  `4 * width <= stride` and `stride * height <= capacity` without overflow.
  Leave row padding untouched.
- **Web** uses relative UTF-8 paths and session-local IDs. Entry and MIME
  strings live until close. Resources require known sizes and
  `RP_STREAM_RANDOM`. Apply stream read semantics to `read_resource`.
- **DeviceTool** borrows the device and metadata during `run` for
  `RP_DIAG_OPEN` or `RP_DIAG_REFRESH`. Never derive an OS path from
  `identity`. Windows uses a physical number or `UINT32_MAX`. Linux needs
  ABI 1.2, `RP_DEVICE_INFO_V1_2_SIZE`, `RP_LOC_BLOCK` and a nonzero disk
  sequence before using major/minor. Check `services` and `query` first.
  If advertised, `RP_DEV_NVME_HEALTH` permits `RP_QUERY_NVME_HEALTH` for
  a 512-byte raw health log in protocol byte order. Device access remains
  subject to host policy.
