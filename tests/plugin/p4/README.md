# P4.0 Windows preview probes

This standalone x64 experiment uses generated files only. It does not build or
load FsRover, a Rover plugin, drivers or mounted images. Its COM stream and
test URLs are private to the probe. Do not point the executable at untrusted
content. It has no production isolation or download policy.

## Run

Use an unelevated VS 2026 x64 developer PowerShell, x64 Python 3.11 or later,
the Evergreen WebView2 Runtime and the
[WebView2 SDK 1.0.3650.58](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3650.58)
in the default user NuGet cache. Only the probe links the static x64 Loader.
One way to populate an empty SDK cache is to restore that package in a
throwaway .NET project outside the repository. No SDK binaries are checked in.

From the repository root, with the primary display unlocked, at least 860 × 900
and the top left of the desktop clear, run

```powershell
python -m pip install --target build/p4/deps psutil Pillow pywin32 python-docx openpyxl python-pptx
python tests/plugin/p4/run.py
```

An existing installation of pywin32 on the Python search path also works.
The Web-only run needs just psutil and Pillow. Use `--suite web` or
`--suite shell` to select a branch. A fast check is
`--suite web --sizes 1 16 --repeats 1`. The full run writes about 1 GiB
of test data and can use several GiB of memory. The 500 MiB case requires
at least 8 GiB available when it starts. Keep other windows and notifications
away from the 800 × 840 popup at (60, 60). The runner saves screen crops
of this area and aborts if it detects an obstruction.

## What to verify

Each run has its own directory under `build/p4/YYYYMMDD-HHMMSS/`.
Keep the JSON files, traces and screenshots together with `sha256.txt`.
All sizes below are binary. A two-page PDF has a blue ONE page, an orange TWO
page and an uncompressed private data stream before the cross-reference
table. The filename size specifies the padding. Page complexity stays constant.
The 1 MiB case reads from memory. Larger fixtures use a seekable file behind
the same read-only IStream. The PDF is never navigated to as a file URL.

* `control/trace.log` is the positive control. A private HTTPS page fetches
  HEAD, a bounded range, a suffix, an invalid offset and an open-ended range.
  It checks 200/206/416, response bytes and range headers, plus 403 for an
  unknown resource. A failed check stops the run.
* Each PDF run starts a fresh InPrivate controller and profile. Compare
  `Accept-Ranges: none` with `bytes` in alternating order. In `trace.log`,
  request rows give method, URL, requested range, status, source start and
  response length. Read rows give source offset, delivered length, cumulative
  bytes and thread ID. All timestamps use the Windows performance counter.
  Check for repeat reads, gaps and real PDF requests carrying a Range header.
* `web.json` records elapsed time from environment creation and from Navigate
  to the first captured page. The runner polls the visible window, requiring
  46 of 60 central samples to match the expected color. It then alternates four
  wheel events inside WebView2, timing each until the opposite page is visible.
  Check the labels in `first.png` and `turn0.png` through `turn3.png`.
  Detection includes capture and polling delay. Read totals measure bytes
  delivered to WebView2, independent of physical I/O and OS caching.
* `memory.json` gives OS peak working set and sampled peak private bytes per
  PID. The runner samples the host and descendants approximately every 50 ms.
  `private_peak` is the largest same-poll sum. Short-lived processes and brief
  spikes may be missed. Peaks in separate processes need not coincide.
* `64-abort` terminates just the test host after four page turns. For both
  shutdown modes the runner waits up to 12 seconds for observed descendants
  and inventories the isolated profile and redirected TEMP/TMP in `files.json`.
  Check `residue` for live PIDs, unreadable files and exact matches for the
  repeated ASCII canary. These scans cannot rule out temporary, transformed,
  compressed or out-of-directory copies. Evidence directories are retained.
* `handlers.json` records the association, selected CLSID, registered server
  version, COM results and child exit status. Only the five known Microsoft
  CLSIDs in the probe are eligible. Inspect both PNGs per case for the
  expected format label. A successful DoPreview alone is insufficient.
  For path-only handlers the runner deliberately supplies a generated local
  fixture. The separate built-in RTF case passes memory only. Compare
  `p4nomatch` (no association) and `injected.log` (simulated activation
  failure before initialization). No registration is changed.

## Observed baseline, 2026-12-21

Windows x64 build 26300, WebView2 Runtime 159.0.4402.72, MSVC v145.
Three runs per row, excluding abnormal termination. Times are medians.
Peak private memory is the largest observed process-tree sample per row.

| Padding MiB | Range advertised | Bytes before first frame | Startup ms | From Navigate ms | Turn ms | Peak private MiB |
|---:|:---:|---:|---:|---:|---:|---:|
| 1 | no | 1,049,642 | 456.5 | 249.0 | 96.3 | 272 |
| 1 | yes | 1,049,642 | 450.6 | 239.2 | 106.2 | 276 |
| 16 | no | 16,778,284 | 592.5 | 388.6 | 70.3 | 305 |
| 16 | yes | 16,778,284 | 591.2 | 379.5 | 90.5 | 304 |
| 64 | no | 67,109,932 | 1,223.9 | 1,008.7 | 103.2 | 637 |
| 64 | yes | 67,109,932 | 1,161.2 | 951.4 | 107.8 | 764 |
| 500 | no | 524,289,070 | 5,898.4 | 5,691.3 | 104.2 | 5,633 |
| 500 | yes | 524,289,070 | 5,906.9 | 5,693.7 | 104.2 | 5,633 |

The positive control passed. Every PDF run issued a single full document GET.
All source bytes arrived sequentially before NavigationCompleted and the
first visible page. Turning pages caused no further source reads. The
largest 500 MiB working sets were 4,017 MiB for the host, 3,110 MiB for
the browser and 1,158 MiB for a renderer. Normal runs left about 6.5–7.7 MiB
of files. The forced exit left 143 files totaling 6,823,405 bytes. No scan
found the literal canary, unreadable files or surviving observed processes.

Word (DOCX and default RTF), Excel and PowerPoint 16.0.17932.21222 and
Edge PDF Previewer 159.0.4402.72 displayed the local samples using file
initialization. All returned E_NOINTERFACE for stream initialization.
Windows RTF Previewer (shell32 10.0.26100.10248) read the entire 36-byte
stream and displayed the RTF label. The unknown extension returned
0x80070483. The injected 0x80080005 stopped before initialization.
No installed handler failed activation during this run.

For the next prototype, start with a 16 MiB PDF limit on x64, one trusted
non-sensitive document at a time. This is a proposed input limit. Memory
use can vary with document complexity. Recheck with real images and
complex PDFs. Keep Shell stream support conditional on actual capability. Test existing read-only
mounts separately before enabling path-based Office previews.
