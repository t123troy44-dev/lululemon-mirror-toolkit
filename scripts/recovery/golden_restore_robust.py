#!/usr/bin/env python3
"""Robust golden restore - handles stale PBL, mode=2, and re-enumerations."""
import usb.core, usb.util, struct, time, sys, hashlib, os

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "flash"))

PARTS = [
    ("boot", 156768, os.path.join(_REPO_ROOT, "firmware", "boot.bin")),
    ("devinfo", 287840, os.path.join(_REPO_ROOT, "firmware", "devinfo.bin")),
    ("system", 289888, os.path.join(_REPO_ROOT, "firmware", "system.bin")),
]

def find_dev():
    return usb.core.find(idVendor=0x05c6, idProduct=0x9008)

def fresh_connect():
    dev = find_dev()
    if dev:
        try:
            usb.util.dispose_resources(dev)
        except:
            pass

    dev = find_dev()
    if not dev:
        return None

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except:
        pass

    try:
        dev.set_configuration()
    except usb.core.USBError as e:
        if "Resource busy" in str(e):
            try:
                dev.reset()
            except:
                pass
            time.sleep(2)
            dev = find_dev()
            if dev:
                try:
                    dev.set_configuration()
                except:
                    return None
        else:
            return None
    return dev

def get_endpoints(dev):
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    ep_in = usb.util.find_descriptor(
        intf,
        custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN
    )
    ep_out = usb.util.find_descriptor(
        intf,
        custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT
    )
    return ep_in, ep_out

def read_hello(dev, timeout=3000):
    ep_in, ep_out = get_endpoints(dev)
    try:
        data = ep_in.read(48, timeout=timeout)
        if len(data) >= 36:
            vals = struct.unpack_from("<IIIIIIIII", bytes(data), 0)
            cmd = vals[0]
            mode = vals[5]
            if cmd == 1:
                return {"mode": mode, "ver": vals[2], "compat": vals[3], "hello": vals}
            elif cmd == 8:
                print("Got RESET_RESPONSE, PBL resetting...")
                return {"reset": True}
        return None
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("Read error: %s" % e)
        return None

def send_reset(dev):
    try:
        ep_in, ep_out = get_endpoints(dev)
        ep_out.write(struct.pack("<II", 7, 8), timeout=3000)
        print("Sahara RESET sent")
        return True
    except Exception as e:
        print("RESET failed: %s" % e)
        return False

print("=== GOLDEN RESTORE [robust] ===")

for attempt in range(10):
    print("\nAttempt %d/10..." % (attempt + 1))

    dev = fresh_connect()
    if not dev:
        print("  No device or cannot claim. Waiting 3s...")
        time.sleep(3)
        continue

    result = read_hello(dev, timeout=3000)

    if result is None:
        print("  No HELLO. Sending RESET...")
        send_reset(dev)
        usb.util.dispose_resources(dev)
        time.sleep(3)
        continue

    if result.get("reset"):
        usb.util.dispose_resources(dev)
        time.sleep(3)
        continue

    mode = result["mode"]
    print("  HELLO received! mode=%d" % mode)

    if mode == 0:
        print("  MODE=0 -- running exploit and flash!")
        usb.util.dispose_resources(dev)

        from warm_boot_v2 import run_exploit
        from flash_hyp_exploit import fh_program, fh_read

        run_exploit()

        for name, sector, path in PARTS:
            with open(path, "rb") as f:
                data = f.read()
            sectors = len(data) // 512
            print("%s: %d bytes at sector %d" % (name, len(data), sector))
            fh_program(sector, sectors, data, name)
            v = fh_read(sector, 2048)
            if v and hashlib.md5(v).hexdigest() == hashlib.md5(data[:1048576]).hexdigest():
                print("  %s VERIFIED" % name)
            else:
                print("  %s VERIFY FAILED" % name)
                sys.exit(1)

        print("\nGOLDEN RESTORE COMPLETE!")
        print("Power cycle now. No D+ short needed.")
        sys.exit(0)

    elif mode == 2:
        print("  MODE=2 (crash). Sending RESET to cycle PBL...")
        send_reset(dev)
        usb.util.dispose_resources(dev)
        time.sleep(3)
        continue

    else:
        print("  Unexpected mode=%d, resetting..." % mode)
        send_reset(dev)
        usb.util.dispose_resources(dev)
        time.sleep(3)
        continue

print("\nFailed after 10 attempts.")
print("PBL is stuck. Need power cycle + D+ short.")
sys.exit(1)
