"""Build from source with Go, rsrc and the official Windows x64 CPython bundle."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parent
os.chdir(root)
source = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path("python-3.13.12-embed-amd64.zip")
if hashlib.sha256(source.read_bytes()).hexdigest() != "76f238f606250c87c6beac75dccd35ee99070a13490555936abb6cb64ecce3d0":
    raise SystemExit("CPython archive checksum mismatch")
with ZipFile(source) as archive, ZipFile("runtime.zip", "w", ZIP_DEFLATED) as bundle:
    for name in archive.namelist():
        bundle.writestr(name,archive.read(name))
    for item in ["gui.py","samples/sample_report.json","log_sentinel/*.py","ui/*","ui/vendor/*","LICENSE","windows/LICENSE-Go"]:
        for path in root.parent.glob(item):
            if path.is_file():
                bundle.write(path,path.relative_to(root.parent))
subprocess.run(["rsrc","-ico","sentinel.ico","-o","icon.syso","-arch","amd64"],check=True)
try:
    subprocess.run(["go","build","-trimpath","-ldflags=-s -w","-o","../Log-Sentinel-2.0.1-Windows-x64.exe","."],
                   env={**os.environ,"GOOS":"windows","GOARCH":"amd64","CGO_ENABLED":"0","GO111MODULE":"off"},check=True)
finally:
    Path("runtime.zip").unlink()
    Path("icon.syso").unlink()
