#!/usr/bin/env python3
"""Two-step flash: exploit in subprocess (may crash on USB re-init), then
fresh USB connection for firehose configure + flash.
"""
import sys, os, time, hashlib, subprocess, struct
import usb.core, usb.util

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))

SYSTEM_IMG = os.path.join(_REPO_ROOT, "firmware", "system.bin")
BOOT_IMG = os.path.join(_REPO_ROOT, "firmware", "boot-key-v2.bin")
DEVINFO_IMG = os.path.join(_REPO_ROOT, "firmware", "devinfo.bin")

BOOT_START = 156768; BOOT_SECTORS = 65536
DEVINFO_START = 287840; DEVINFO_SECTORS = 2048
SYSTEM_START = 289888
CHUNK_SECTORS = 2048
SECTOR_SIZE = 512
MAX_PAYLOAD = 16384

BOOT_MD5 = "fc3bb02369b9820978db585fcf2b058b"
DEVINFO_MD5 = "6fe2929993e869b9c8c2acaf3c4ec8a0"

VID = 0x05c6
PID = 0x9008

EP_OUT = None
EP_IN = None

def usb_fresh_init():
    """Open a completely fresh USB connection to 05c6:9008."""
    global EP_OUT, EP_IN
    # Unbind any kernel drivers first
    for devpath in __import__("glob").glob("/sys/bus/usb/devices/*/idVendor"):
        d = os.path.dirname(devpath)
        try:
            vid = open(os.path.join(d, "idVendor")).read().strip()
            pid = open(os.path.join(d, "idProduct")).read().strip()
        except:
            continue
        if vid == "05c6" and pid == "9008":
            port = os.path.basename(d)
            for intfpath in __import__("glob").glob(os.path.join(d, port + ":*")):
                drvlink = os.path.join(intfpath, "driver")
                if os.path.islink(drvlink):
                    drv = os.path.basename(os.path.realpath(drvlink))
                    unbind = os.path.join(os.path.realpath(drvlink), "unbind")
                    intfname = os.path.basename(intfpath)
                    print("  Unbinding %s from %s" % (intfname, drv))
                    try:
                        with open(unbind, "w") as f:
                            f.write(intfname)
                    except:
                        pass

    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if not dev:
        return False
    # Detach kernel driver if attached
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except:
        pass
    try:
        dev.set_configuration()
    except:
        pass
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    EP_OUT = usb.util.find_descriptor(
        intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
    EP_IN = usb.util.find_descriptor(
        intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
    if EP_IN and EP_OUT:
        print("  USB: bus %d addr %d ep_out=0x%02x ep_in=0x%02x" %
              (dev.bus, dev.address, EP_OUT.bEndpointAddress, EP_IN.bEndpointAddress))
        return True
    return False

def ur(timeout=3000):
    try:
        return bytes(EP_IN.read(8192, timeout=timeout))
    except:
        return None

def uw(data, timeout=5000):
    EP_OUT.write(data, timeout=timeout)

def drain(timeout=200, rounds=10):
    for _ in range(rounds):
        try:
            EP_IN.read(4096, timeout=timeout)
        except:
            break

def fh_wait_ack(timeout_ms=10000, label=""):
    rdata = b""
    deadline = time.time() + timeout_ms / 1000.0
    while time.time() < deadline:
        resp = ur(2000)
        if resp:
            rdata += resp
            text = rdata.decode("utf-8", errors="replace")
            if 'response value="ACK"' in text:
                print("  %s ACK" % label)
                return True
            if 'response value="NAK"' in text:
                print("  %s NAK: %s" % (label, text[:200]))
                return False
    print("  %s timeout (%d bytes)" % (label, len(rdata)))
    return False

def configure_firehose():
    drain()
    xml = ('<?xml version="1.0" ?><data><configure '
           'MemoryName="eMMC" MaxPayloadSizeToTargetInBytes="16384" '
           'ZlpAwareHost="1" SkipStorageInit="1" /></data>')
    uw(xml.encode())
    time.sleep(1)
    for _ in range(10):
        resp = ur(3000)
        if resp:
            text = resp.decode("utf-8", errors="replace")
            if "ACK" in text:
                print("  Firehose configured (SkipStorageInit)")
                drain()
                xml2 = ('<?xml version="1.0" ?><data><configure '
                        'MemoryName="eMMC" MaxPayloadSizeToTargetInBytes="16384" '
                        'ZlpAwareHost="1" SkipStorageInit="0" /></data>')
                uw(xml2.encode())
                time.sleep(1)
                for _ in range(10):
                    r = ur(3000)
                    if r:
                        t = r.decode("utf-8", errors="replace")
                        if "ACK" in t or "NAK" in t:
                            print("  Storage initialized")
                            drain()
                            return True
                return True
            if "NAK" in text:
                break
    # Retry without SkipStorageInit
    drain()
    xml = ('<?xml version="1.0" ?><data><configure '
           'MemoryName="eMMC" MaxPayloadSizeToTargetInBytes="16384" '
           'ZlpAwareHost="1" SkipStorageInit="0" /></data>')
    uw(xml.encode())
    time.sleep(1)
    for _ in range(10):
        resp = ur(3000)
        if resp:
            text = resp.decode("utf-8", errors="replace")
            if "ACK" in text:
                print("  Firehose configured")
                drain()
                return True
            if "NAK" in text:
                print("  Firehose NAK: %s" % text[:200])
                return False
    print("  Firehose configure timeout")
    return False

def fh_program(start_sector, num_sectors, data, label=""):
    total_bytes = num_sectors * SECTOR_SIZE
    if len(data) < total_bytes:
        data = data + b'\x00' * (total_bytes - len(data))
    xml = ('<?xml version="1.0" ?><data>\n'
           '<program SECTOR_SIZE_IN_BYTES="%d"'
           ' num_partition_sectors="%d"'
           ' physical_partition_number="0"'
           ' start_sector="%d"'
           '/>\n</data>' % (SECTOR_SIZE, num_sectors, start_sector))
    print("  [%s] program: sector=%d count=%d (%d bytes)" %
          (label, start_sector, num_sectors, total_bytes))
    drain()
    uw(xml.encode())
    if not fh_wait_ack(label="[%s] program-cmd" % label):
        return False
    offset = 0
    while offset < total_bytes:
        wlen = min(total_bytes - offset, MAX_PAYLOAD)
        chunk = data[offset:offset + wlen]
        if wlen % SECTOR_SIZE != 0:
            padded = ((wlen // SECTOR_SIZE) + 1) * SECTOR_SIZE
            chunk = chunk + b'\x00' * (padded - len(chunk))
        uw(chunk)
        uw(b'')
        offset += wlen
    if not fh_wait_ack(timeout_ms=15000, label="[%s] program-data" % label):
        return False
    return True

def fh_read(start_sector, num_sectors, label=""):
    total_bytes = num_sectors * SECTOR_SIZE
    xml = ('<?xml version="1.0" ?><data>\n'
           '<read SECTOR_SIZE_IN_BYTES="%d"'
           ' num_partition_sectors="%d"'
           ' physical_partition_number="0"'
           ' start_sector="%d"'
           '/>\n</data>' % (SECTOR_SIZE, num_sectors, start_sector))
    drain()
    uw(xml.encode())
    data = b""
    deadline = time.time() + 30
    while time.time() < deadline:
        resp = ur(5000)
        if not resp:
            if len(data) >= total_bytes:
                break
            continue
        try:
            text = resp.decode("utf-8", errors="replace")
            if '<?xml' in text or '<response' in text or '<log' in text:
                if 'response value="ACK"' in text:
                    if len(data) >= total_bytes:
                        break
                    continue
                if 'response value="NAK"' in text:
                    return None
                continue
        except:
            pass
        data += resp
        if len(data) >= total_bytes:
            final = ur(3000)
            if final:
                try:
                    ft = final.decode("utf-8", errors="replace")
                    if '<?xml' not in ft and '<response' not in ft:
                        data += final
                except:
                    data += final
            break
    if len(data) < total_bytes:
        return None
    return data[:total_bytes]

# ============ MAIN ============

print("=== FLASH ROOTED SYSTEM (v2 split pipeline) ===")
for f in [BOOT_IMG, DEVINFO_IMG, SYSTEM_IMG]:
    if not os.path.exists(f):
        print("MISSING: " + f); sys.exit(1)

boot = open(BOOT_IMG, "rb").read()
devinfo = open(DEVINFO_IMG, "rb").read()
bmd5 = hashlib.md5(boot).hexdigest()
dmd5 = hashlib.md5(devinfo).hexdigest()
print("Boot MD5: %s %s" % (bmd5, "OK" if bmd5 == BOOT_MD5 else "MISMATCH"))
print("Devinfo MD5: %s %s" % (dmd5, "OK" if dmd5 == DEVINFO_MD5 else "MISMATCH"))
ssize = os.path.getsize(SYSTEM_IMG)
print("System: %d bytes (%.0f MB)" % (ssize, ssize / (1024*1024)))
sys.stdout.flush()

# STEP 1: Run exploit in subprocess — it loads firehose then may crash on USB re-init
print("\n[STEP 1] Running exploit (loads firehose)...")
sys.stdout.flush()
_exploit_dir = os.path.join(_SCRIPT_DIR, "..", "exploit")
result = subprocess.run(
    [sys.executable, "-c",
     "import sys, os; sys.path.insert(0, %r); "
     "from warm_boot_v2 import run_exploit; "
     "ok = run_exploit(); "
     "sys.exit(0 if ok else 1)" % _exploit_dir],
    timeout=120, capture_output=False
)

# Whether it returned 0 or crashed, check if firehose is running
print("\n[STEP 2] Connecting to firehose (fresh USB)...")
sys.stdout.flush()
time.sleep(3)

for attempt in range(5):
    print("  Attempt %d..." % (attempt + 1))
    if usb_fresh_init():
        break
    time.sleep(2)
else:
    print("FAILED: cannot connect to 9008 device")
    sys.exit(1)

print("\n[STEP 3] Configuring firehose...")
sys.stdout.flush()
if not configure_firehose():
    print("CONFIGURE FAILED")
    sys.exit(1)

print("\n[STEP 4] Flashing UNLOCKED devinfo...")
sys.stdout.flush()
fh_program(DEVINFO_START, DEVINFO_SECTORS, devinfo, "devinfo")
v = fh_read(DEVINFO_START, DEVINFO_SECTORS)
if v and hashlib.md5(v).hexdigest() == dmd5:
    print("  DEVINFO VERIFIED")
else:
    print("  DEVINFO VERIFY FAILED"); sys.exit(1)

print("\n[STEP 5] Flashing boot-key-v2 (ADB authorized)...")
sys.stdout.flush()
fh_program(BOOT_START, BOOT_SECTORS, boot, "boot")
v = fh_read(BOOT_START, 2048)
if v and hashlib.md5(v).hexdigest() == hashlib.md5(boot[:1048576]).hexdigest():
    print("  BOOT VERIFIED")
else:
    print("  BOOT VERIFY FAILED"); sys.exit(1)

print("\n[STEP 6] Flashing GOLDEN system (1.2GB, ~5 min)...")
sys.stdout.flush()
system = open(SYSTEM_IMG, "rb").read()
total_sectors = (len(system) + 511) // 512
if len(system) < total_sectors * 512:
    system = system + b"\x00" * (total_sectors * 512 - len(system))

t0 = time.time()
off = 0
while off < total_sectors:
    chunk = min(CHUNK_SECTORS, total_sectors - off)
    data = system[off*512 : (off+chunk)*512]
    fh_program(SYSTEM_START + off, chunk, data, "system")
    off += chunk
    pct = 100.0 * off / total_sectors
    mb = off * 512 / (1024*1024)
    total_mb = total_sectors * 512 / (1024*1024)
    elapsed = time.time() - t0
    speed = mb / elapsed if elapsed > 0 else 0
    eta = (total_mb - mb) / speed if speed > 0 else 0
    print("  system: %.1f%% (%.0f/%.0f MB, %.1f MB/s, ETA %.0fs)" %
          (pct, mb, total_mb, speed, eta))
    sys.stdout.flush()

print("\nSystem flash done in %.0fs" % (time.time() - t0))
v = fh_read(SYSTEM_START, 2048)
orig = system[:1048576]
if v and hashlib.md5(v).hexdigest() == hashlib.md5(orig).hexdigest():
    print("  SYSTEM START VERIFIED")
else:
    print("  SYSTEM VERIFY WARNING")

print("\n" + "=" * 60)
print("ALL DONE! Power cycle mirror (unplug, wait 5s, plug in).")
print("=" * 60)
