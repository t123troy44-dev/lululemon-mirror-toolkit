#!/usr/bin/env python3
"""Check mirror's secure boot state via Sahara COMMAND mode.
NO D+ short needed — just power cycle the mirror.
Reads HW_ID, serial, PK hash to determine if secure boot fuses are blown."""
import struct, time, sys
import usb.core, usb.util

VID, PID = 0x05c6, 0x9008

SAHARA_HELLO = 0x01
SAHARA_HELLO_RESP = 0x02
SAHARA_CMD_READY = 0x0B
SAHARA_CMD_EXECUTE = 0x0C
SAHARA_CMD_EXECUTE_RSP = 0x0D
SAHARA_CMD_EXECUTE_DATA = 0x0E
SAHARA_END_TRANSFER = 0x04
SAHARA_RESET_REQ = 0x07

# Command IDs
SAHARA_EXEC_CMD_SERIAL = 0x01
SAHARA_EXEC_CMD_HWID = 0x02
SAHARA_EXEC_CMD_PKHASH = 0x03
SAHARA_EXEC_CMD_SBL_VER = 0x07

def main():
    print("=" * 60)
    print(" MIRROR SECURE BOOT CHECK (no D+ short needed)")
    print("=" * 60)
    print("\n Just power cycle the mirror (no D+ short).")
    print(" Waiting for device...")

    dev = None
    for _ in range(60):
        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev: break
        time.sleep(1)
    if not dev:
        print("No device"); sys.exit(1)

    try: dev.set_configuration()
    except: pass
    cfg = dev.get_active_configuration()
    intf = cfg[(0,0)]
    ep_out = usb.util.find_descriptor(intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
    ep_in = usb.util.find_descriptor(intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)

    def ur(t=5000):
        try: return bytes(ep_in.read(4096, timeout=t))
        except: return None

    def uw(d, t=5000):
        try: ep_out.write(d, timeout=t); return True
        except: return False

    print(f"Device: bus {dev.bus} addr {dev.address}")

    # Read HELLO
    resp = ur(8000)
    if not resp:
        print("No HELLO — PBL timed out. Power cycle again.")
        sys.exit(1)

    cmd = struct.unpack_from('<I', resp, 0)[0]
    if cmd != SAHARA_HELLO:
        print(f"Not HELLO: 0x{cmd:x}"); sys.exit(1)

    mode = struct.unpack_from('<I', resp, 20)[0] if len(resp) >= 24 else -1
    ver = struct.unpack_from('<I', resp, 8)[0] if len(resp) >= 12 else 2
    compat = struct.unpack_from('<I', resp, 12)[0] if len(resp) >= 16 else 1
    print(f"HELLO: mode={mode} ver={ver} compat={compat}")

    # Request COMMAND mode (mode=3)
    print("\nRequesting COMMAND mode...")
    uw(struct.pack('<IIIIIIIIIIII', SAHARA_HELLO_RESP, 0x30, ver, compat, 0, 3, 1, 2, 3, 4, 5, 6))

    # Wait for CMD_READY
    r = ur(5000)
    if not r:
        print("No response to HELLO_RESP")
        sys.exit(1)

    c = struct.unpack_from('<I', r, 0)[0]
    if c == SAHARA_CMD_READY:
        print("CMD_READY received — COMMAND mode active!\n")
    elif c == SAHARA_END_TRANSFER:
        st = struct.unpack_from('<I', r, 12)[0] if len(r) >= 16 else 0
        print(f"END_TRANSFER status=0x{st:x} — PBL rejected COMMAND mode")
        print("PBL may only support IMAGE_TX mode")
        sys.exit(1)
    else:
        print(f"Unexpected response: cmd=0x{c:x}")
        # Try continuing anyway

    def exec_cmd(cmd_id, name):
        # Send EXECUTE request
        pkt = struct.pack('<III', SAHARA_CMD_EXECUTE, 12, cmd_id)
        if not uw(pkt):
            print(f"  {name}: write failed"); return None

        r = ur(5000)
        if not r:
            print(f"  {name}: no response"); return None

        c = struct.unpack_from('<I', r, 0)[0]
        if c == SAHARA_CMD_EXECUTE_RSP:
            if len(r) >= 16:
                resp_cmd = struct.unpack_from('<I', r, 8)[0]
                resp_len = struct.unpack_from('<I', r, 12)[0]
                if resp_len > 0:
                    # Send EXECUTE_DATA to get the data
                    pkt2 = struct.pack('<III', SAHARA_CMD_EXECUTE_DATA, 12, cmd_id)
                    uw(pkt2)
                    data = ur(5000)
                    if data:
                        return data
                    print(f"  {name}: no data"); return None
                else:
                    print(f"  {name}: zero-length response")
                    return None
        elif c == SAHARA_END_TRANSFER:
            st = struct.unpack_from('<I', r, 12)[0] if len(r) >= 16 else 0
            print(f"  {name}: NAK status=0x{st:x}")
            return None

        print(f"  {name}: unexpected cmd=0x{c:x}")
        return None

    # Read identity info
    print("Reading device identity...")
    print("-" * 40)

    # Serial number
    data = exec_cmd(SAHARA_EXEC_CMD_SERIAL, "Serial")
    if data:
        serial = struct.unpack_from('<I', data, 0)[0] if len(data) >= 4 else 0
        print(f"  Serial: 0x{serial:08x} ({serial})")

    # HW_ID
    data = exec_cmd(SAHARA_EXEC_CMD_HWID, "HW_ID")
    if data:
        if len(data) >= 8:
            hwid = struct.unpack_from('<Q', data, 0)[0]
            print(f"  HW_ID: 0x{hwid:016x}")
            msm_id = (hwid >> 32) & 0xFFFFFFFF
            oem_id = (hwid >> 16) & 0xFFFF
            model_id = hwid & 0xFFFF
            print(f"    MSM_ID: 0x{msm_id:08x}  OEM_ID: 0x{oem_id:04x}  MODEL_ID: 0x{model_id:04x}")

    # PK Hash (public key hash — if non-zero, secure boot is ENABLED)
    data = exec_cmd(SAHARA_EXEC_CMD_PKHASH, "PK Hash")
    if data:
        pkhash = data[:32] if len(data) >= 32 else data
        pkhash_hex = pkhash.hex()
        print(f"  PK Hash: {pkhash_hex[:64]}")
        if pkhash == bytes(len(pkhash)):
            print("  >>> PK HASH IS ALL ZEROS — SECURE BOOT NOT ENABLED! <<<")
            print("  >>> PBL accepts ANY SBL1 without signature check! <<<")
            print("  >>> Just flash fullfix SBL1 and power cycle — it will boot! <<<")
        else:
            print("  >>> PK HASH IS SET — SECURE BOOT IS ENABLED <<<")
            print("  >>> PBL requires valid RSA signature on SBL1 <<<")

    # SBL version
    data = exec_cmd(SAHARA_EXEC_CMD_SBL_VER, "SBL Version")
    if data:
        if len(data) >= 4:
            sbl_ver = struct.unpack_from('<I', data, 0)[0]
            print(f"  SBL Version: {sbl_ver}")

    print("\n" + "-" * 40)

    # Reset device
    print("\nResetting device...")
    uw(struct.pack('<II', SAHARA_RESET_REQ, 8))
    print("Done.")


if __name__ == '__main__':
    main()
