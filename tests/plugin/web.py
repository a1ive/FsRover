# SPDX-License-Identifier: GPL-3.0-or-later
"""Run after a Release x64 build from the x64 developer prompt."""
import io
import json
import shutil
import tarfile
from run import BUILD, ROOT, HERE, compile_host, run

OUT = ROOT / "build/p42"
GUI = OUT / "gui"
PAGE = b"""<!doctype html><meta charset=utf-8>
<link rel=stylesheet href=main.css><link rel=stylesheet href=more.css>
<h1 id=test>FsRover Web Viewer</h1>
<script>document.title='unsafe';document.body.style.background='red'</script>
<img src="https://example.invalid/test.png">
<iframe src="next.html"></iframe>
<a id=dl download="p42-blocked.html" href="next.html">Download</a>
<a id=next href="next.html">Next</a>"""


def build():
    package = GUI / "plugins/web"
    package.mkdir(parents=True, exist_ok=True)
    run("cl", "/nologo", "/MT", "/W4", "/WX", "/std:clatest", "/LD", f"/I{ROOT / 'sdk'}",
        HERE / "web.c", "/Feweb.dll", cwd=package)
    manifest = dict(schema=1, id="org.test.web", name="Web", version="1", module="web.dll",
                    target="windows-x64", abi=dict(major=1, min_minor=1),
                    handlers=[dict(id="page", name="Page", kind="web_viewer", extensions=[".web"])])
    (package / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    shutil.copyfile(BUILD / "FsRover.exe", GUI / "FsRover.exe")
    with tarfile.open(OUT / "sample.tar", "w") as archive:
        item = tarfile.TarInfo("sample.web")
        item.size = len(PAGE)
        archive.addfile(item, io.BytesIO(PAGE))
    compile_host("web_host", OUT, web=True)


if __name__ == "__main__":
    build()
    run(OUT / "web_host.exe", GUI / "plugins", OUT / "sample.tar", cwd=OUT)
