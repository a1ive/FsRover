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

## Compare runs

Group normal runs by PDF padding and advertised Range support. Use the
same number of repetitions for each pair. Report the median startup,
navigation and page-turn times, bytes delivered before the first visible
page and the maximum sampled process-tree private memory. Report forced
termination separately. If the positive control fails, resolve that failure
before interpreting PDF requests.

Check the request trace to distinguish full downloads from range reads.
Record whether turning pages causes additional source reads. For each
Shell handler, distinguish activation, stream or file initialization and
visible output. Record missing associations and skipped cases separately.
The probe uses generated local files. Test image-backed streams and mounted
paths with the [product checks](../README.md#p45-shell-stream-preview).
