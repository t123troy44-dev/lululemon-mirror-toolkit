#!/usr/bin/env python3
"""
Single-shot auto restore: waits for fresh 9008 device, runs exploit, flashes golden images.
NO separate mode checking. NO background scripts fighting for the USB device.
This is the ONLY script that should be running when Troy does the D+ short.
"""
import usb.core, usb.util, struct, time, sys, hashlib, os, subprocess

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "flash"))

PARTS = [
    ("boot", 156768, os.path.join(_REPO_ROOT, "firmware", "boot.bin")),
    ("devinfo", 287840, os.path.join(_REPO_ROOT, "firmware", "devinfo.bin")),
    ("system", 289888, os.path.join(_REPO_ROOT, "firmware", "system.bin")),
]

def wait_for_device_gone(timeout=300):
    """Wait for 9008 to disappear (power unplug)."""
    start = time.time()
    while time.time() - start < timeout:
        dev = usb.core.find(idVendor=0x05c6, idProduct=0x9008)
        if not dev:
            return True
        time.sleep(0.5)
    return False

def wait_for_fresh_device(timeout=120):
    """Wait for 9008 to appear (D+ short power on)."""
    start = time.time()
    while time.time() - start < timeout:
        dev = usb.core.find(idVendor=0x05c6, idProduct=0x9008)
        if dev:
            return dev
        time.sleep(0.5)
    return None

print("=" * 60)
print("GOLDEN RESTORE - AUTO")
print("=" * 60)
print("")
print("Step 1: Waiting for mirror to disappear from USB...")
print("        (Unplug the mirror's POWER cable)")
print("")

# Check if device is currently on USB
dev = usb.core.find(idVendor=0x05c6, idProduct=0x9008)
if dev:
    print("Mirror is currently on USB. Waiting for power unplug...")
    usb.util.dispose_resources(dev)
    if not wait_for_device_gone(600):
        print("Timeout waiting for mirror to disconnect.")
        sys.exit(1)
    print("Mirror disconnected!")
else:
    print("Mirror not on USB. Ready for D+ short.")

print("")
print("Step 2: Waiting for fresh 9008 (D+ short + power on)...")
print("        Short D+ to GND, plug power, release after 3s")
print("")

dev = wait_for_fresh_device(300)
if not dev:
    print("Timeout waiting for 9008.")
    sys.exit(1)

print("Fresh 9008 detected! bus=%d addr=%d" % (dev.bus, dev.address))
usb.util.dispose_resources(dev)

# Small delay for PBL to fully initialize
time.sleep(1)

print("")
print("Step 3: Running exploit + golden restore...")
print("")

from warm_boot_v2 import run_exploit
from flash_hyp_exploit import fh_program, fh_read

result = run_exploit()
if not result:
    print("EXPLOIT FAILED")
    sys.exit(1)

print("")
for name, sector, path in PARTS:
    with open(path, "rb") as f:
        data = f.read()
    sectors = len(data) // 512
    print("%s: %d bytes (%d sectors) at sector %d" % (name, len(data), sectors, sector))
    fh_program(sector, sectors, data, name)
    v = fh_read(sector, 2048)
    if v and hashlib.md5(v).hexdigest() == hashlib.md5(data[:1048576]).hexdigest():
        print("  VERIFIED OK")
    else:
        print("  VERIFY FAILED!")
        sys.exit(1)

print("")
print("=" * 60)
print("GOLDEN RESTORE COMPLETE!")
print("Power cycle now (no D+ short) to boot.")
print("=" * 60)
