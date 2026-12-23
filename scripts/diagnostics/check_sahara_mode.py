#!/usr/bin/env python3
import usb.core, struct, sys
dev = usb.core.find(idVendor=0x05c6, idProduct=0x9008)
if not dev:
    print(-1)
    sys.exit(0)
try:
    dev.set_configuration()
    data = dev.read(0x81, 48, timeout=3000)
    if len(data) >= 12:
        mode = struct.unpack("<I", bytes(data[8:12]))[0]
        print(mode)
    else:
        print(-2)
except Exception:
    print(-3)
