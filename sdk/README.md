# FsRover Plugin SDK 1.2

**Native ABI 1.2 and manifest schema 1 are frozen.** A conforming binary keeps
its existing 1.x interface on newer 1.x hosts for the same target. Declare the
lowest version that supplies the features you require. The host still decides
which packages, services and operations it permits.

- [Public C header](rover_plugin.h) and [ABI contract](ABI.md)
- [Manifest schema 1](MANIFEST.md)
- [Version, target and frontend compatibility](COMPATIBILITY.md)
- [Change history](CHANGELOG.md)

## Build the example

Extract `FsRover-Plugin-SDK-1.2.zip` and run the commands in its root, or
start in the source tree's `sdk` directory. The [C example](examples/prefix.c)
uses only the header and the C runtime. Use CMake 3.21 or newer and a C17
compiler. No FsRover import library or GRUB headers are needed.

Windows with Visual Studio 2026, using `Win32` or `ARM64` in place of `x64`
when appropriate

```powershell
cmake -S examples -B out -G "Visual Studio 18 2026" -A x64
cmake --build out --config Release
```

Linux x64

```sh
cmake -S examples -B out -DCMAKE_BUILD_TYPE=Release
cmake --build out
```

The result is `out/plugins/prefix/` with `plugin.json` and `prefix.dll` or
`prefix.so`. The module uses the 1.0 prefix of `rp_handler`. It reads up to
16 logical bytes, handles short reads and emits a range for nonempty input.

## Try it in FsRover

1. Close FsRover. Copy the `prefix` directory under `plugins` next to a
   matching Windows `FsRover.exe`. Use only packages you trust.
2. Start without elevation and enable **Prefix Inspector** for this session
   in **Settings → Plugins**. Elevated sessions, both CLIs and GtkRover
   restrict packages to build-time pins and will reject a local sample.
3. Right-click a file and choose **Inspect → First 16 bytes**. A file
   containing ASCII `ABC` gives `414243` and a three-byte range at zero.
   An empty file has no range. Close FsRover before replacing the package.

To adapt it, change the IDs, names and version together in the source and
[manifest template](examples/plugin.json.in). Build each target separately.
The SDK archive includes the GPL-3.0-or-later license text in `LICENSE`.
