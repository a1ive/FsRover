# Font Viewer

The Windows and Linux x64 packages register `org.fsrover.font/preview` as an experimental
ABI 1.0 paged bitmap viewer. It supports scalable OpenType fonts with
TrueType or CFF outlines, including collections. The plugin never installs
a font. It has no browser, system font or GUI dependency.

## Build

Initialize the [FreeType submodule](https://github.com/freetype/freetype)
at `third_party/freetype` with `git submodule update --init -- plugins/font/third_party/freetype`
from the repository root. The selected release is 2.14.3, tag
`VER-2-14-3`, commit `0a0221a1347e2f1e07c395263540026e9a0aa7c7`.
Build Rover.slnx in Release for x64, x86 or ARM64. The GUI hashes the
manifest and DLL from the same build. The package directory contains
only those two files. Keep the license files under `licenses/freetype`.

[font.vcxproj](font.vcxproj) compiles the unmodified upstream sources into
the DLL with the static CRT. [modules.h](modules.h) selects the SFNT,
TrueType, CFF, PostScript support and smooth raster modules. [options.h](options.h)
disables file-backed streams, environment properties, resource-fork guessing,
zlib and SVG. Only the affected vendor translation units suppress MSVC's
size conversion diagnostics. No nested FreeType submodules are needed.
See [third-party notices](../../THIRD_PARTY_NOTICES.txt) for the selected
GPL option and the separate hash table notice.

### Linux x64

With the same submodule initialized, configure the repository with
`-DROVER_GTK_REQUIRED=ON -DROVER_BUNDLE_FONT=ON`. The [CMake build](../../common/plugin/build.cmake)
selects the same sources and configuration as MSBuild. The version script
exports only `rover_plugin_init`. The module has no system FreeType dependency.
Install the matching `bin/plugins/font/{plugin.json,font.so}` and
`share/licenses/fsrover/freetype/` with the executable, together with
`share/licenses/fsrover/THIRD_PARTY_NOTICES.txt`. Keep the module
byte-identical to the build output, including when packaging an AppImage.

[GtkRover](../../GtkRover/bitmapview.cpp) uses the Linux x64 restricted
parser. It requires Landlock, seccomp and executable sealed memory files.
Use **Preview…** on a supported file inside a host image. The worker
keeps the stream open until the preview closes. Disk images in use cannot
be detached. No CLI viewer or device access is added.

## Document model

- [font.cpp](font.cpp) checks the signature and input budget, merges
  short reads up to the declared file size, then opens memory faces over
  one buffer. The host owns the source. The plugin keeps neither a stream
  nor a job token across calls. Each face must be scalable and have at
  most 65,535 glyphs. The file limit is 128 MiB with up to 64 faces.
- The first N pages are specimens for faces 0 through N−1. Each face then
  contributes ceil(glyphs / 128) grid pages, in face order. At most one
  FreeType face and its reverse character map are active at a time.
- [raster.cpp](raster.cpp) draws at the requested DPI in a fixed 864 × 648 pt
  layout. FreeType emits clipped grayscale spans directly into an opaque
  BGRA tile. Auxiliary labels use a small built-in ASCII alphabet. Names
  are abbreviated and unsupported characters appear as question marks.
- Each cell identifies the glyph by GID, with the first Unicode scalar from
  the selected Unicode cmap if available. Other mappings and variation
  sequences are omitted. A blank cell can be a space or a glyph without
  an outline. A symbol-only specimen samples the first 1,024 glyphs.
- No system fallback, hinting, complex shaping, color composition or custom
  axis coordinates. Variable fonts use their default instance. WOFF, WOFF2,
  SVG-only and bitmap-only fonts are outside this version.

[Reproduction and GUI checks](../../tests/plugin/README.md#p8-font-viewer).
