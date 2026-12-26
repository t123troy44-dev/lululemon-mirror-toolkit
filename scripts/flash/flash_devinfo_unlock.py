#!/usr/bin/env python3
"""Flash devinfo_unlocked.bin via EDL/firehose."""
import sys, os, hashlib

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
from warm_boot_v2 import run_exploit
from flash_hyp_exploit import fh_program, fh_read

DEVINFO_SECTOR = 287840
DEVINFO_COUNT = 2048

run_exploit()

with open(os.path.join(_REPO_ROOT, "firmware", "devinfo_unlocked.bin"), "rb") as f:
    devinfo = f.read()
print(f"Devinfo: {len(devinfo)} bytes, md5={hashlib.md5(devinfo).hexdigest()}")
print(f"Byte 0x0D = 0x{devinfo[0x0D]:02x}")
fh_program(DEVINFO_SECTOR, DEVINFO_COUNT, devinfo, "devinfo-unlock")

print("Verifying...")
v = fh_read(DEVINFO_SECTOR, 2048)
if v and hashlib.md5(v).hexdigest() == hashlib.md5(devinfo).hexdigest():
    print("VERIFIED OK")
else:
    print("VERIFY FAILED - checking bytes")
    if v:
        print(f"Read md5={hashlib.md5(v).hexdigest()}")
        print(f"Read[0:16]={v[:16].hex()}")
    sys.exit(1)
