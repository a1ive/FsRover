# SPDX-License-Identifier: GPL-3.0-or-later
"""Run in a non-elevated x64 developer prompt with Windows RTF Previewer registered."""
import io
import tarfile

from run import ROOT, compile_host, run

OUT = ROOT / "build/p45"

if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    compile_host("shell_host", OUT, shell=True)
    with tarfile.open(OUT / "shell.tar", "w") as archive:
        for name in ("test.rtf", "unassociated.p45unknown"):
            data = rb"{\rtf1\ansi FsRover P4.5 stream}"
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    run(OUT / "shell_host.exe", OUT / "shell.tar", cwd=OUT)
