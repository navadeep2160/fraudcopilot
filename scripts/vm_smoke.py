"""Boot a diskless Linux guest to inspect the project's built-in signed fixture as data."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

FIXTURE_SHA = "b965959387ebe9e154ce7dedabb1440ed41579e7d4e0d2ce95f816cf9280f421"
INIT = b"""#!/bin/busybox sh
set -eu
B=/bin/busybox
$B mount -t sysfs sys /sys
$B unzip -l /fixture.apk | $B grep -q AndroidManifest.xml
$B unzip -l /fixture.apk | $B grep -q classes.dex
set -- $($B sha256sum /fixture.apk)
echo "FC_GUEST $1 $($B uname -r) $($B ls /sys/class/net | $B tr '\\n' ',')"
$B poweroff -f
"""


def initrd(busybox, fixture):
    if hashlib.sha256(fixture).hexdigest() != FIXTURE_SHA:
        raise ValueError("Only the pinned authored fixture is accepted")
    entries = [("bin", 0o040755,b""), ("sys",0o040755,b""), ("dev",0o040755,b""),
               ("dev/console",0o020600,b""), ("bin/busybox",0o100755,busybox),
               ("fixture.apk",0o100400,fixture),("init",0o100755,INIT),("TRAILER!!!",0,b"")]
    out=bytearray()
    for i,(name,mode,data) in enumerate(entries,1):
        major,minor=(5,1) if name=="dev/console" else (0,0)
        fields=(i,mode,0,0,1,0,len(data),0,0,major,minor,len(name)+1,0)
        out.extend(("070701"+"".join(f"{x:08x}" for x in fields)+name+"\0").encode())
        out.extend(b"\0"*(-len(out)%4))
        out.extend(data)
        out.extend(b"\0"*(-len(out)%4))
    return gzip.compress(bytes(out),mtime=0)


def check_serial(serial):
    matches=re.findall(r"^FC_GUEST ([a-f0-9]{64}) ([\w.+-]+) ([\w,.-]+)\s*$",serial,re.M)
    if len(matches)!=1 or matches[0][0]!=FIXTURE_SHA or matches[0][2]!="lo,":
        raise ValueError("Guest did not attest the pinned fixture and loopback-only network")
    return {"kernel":matches[0][1],"fixture_sha256":FIXTURE_SHA,"network_interfaces":["lo"],
            "scope":"signed test fixture archive inventory and digest inside diskless Linux guest"}


def run(args):
    fixture=base64.b64decode(Path("tests/fixtures/inventory.b64").read_text())
    with tempfile.TemporaryDirectory() as tmp:
        image=Path(tmp)/"initrd.gz"
        image.write_bytes(initrd(args.busybox.read_bytes(),fixture))
        cmd=[args.qemu,"-accel","tcg","-m","256","-smp","1","-nodefaults","-nic","none",
             "-display","none","-monitor","none","-serial","stdio","-no-reboot",
             "-kernel",str(args.kernel),"-initrd",str(image),
             "-append","console=ttyS0 rdinit=/init panic=1 quiet"]
        if getattr(args, "firmware_dir", None):
            cmd.extend(["-L", str(args.firmware_dir)])
        if args.bios:
            cmd.extend(["-bios",str(args.bios)])
        proc=subprocess.run(cmd,capture_output=True,timeout=120,check=True)
        serial=proc.stdout.decode(errors="replace")
        if args.serial_log:
            args.serial_log.write_text(serial)
        report=check_serial(serial)
        report["kernel_sha256"]=hashlib.sha256(args.kernel.read_bytes()).hexdigest()
        report["busybox_sha256"]=hashlib.sha256(args.busybox.read_bytes()).hexdigest()
        report["qemu_version"]=subprocess.check_output([args.qemu,"--version"],timeout=5,text=True).splitlines()[0]
        args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("kernel","busybox","output"):
        p.add_argument("--"+arg,type=Path,required=True)
    p.add_argument("--qemu",default="qemu-system-x86_64")
    p.add_argument("--firmware-dir",type=Path)
    p.add_argument("--bios",type=Path)
    p.add_argument("--serial-log",type=Path)
    run(p.parse_args())
