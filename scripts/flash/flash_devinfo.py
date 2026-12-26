#!/usr/bin/env python3
"""Flash devinfo_unlocked.bin via CVE exploit + firehose.
Reuses proven fh_program/fh_wait_ack from flash_hyp_exploit.py."""
import sys, os, time, hashlib

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
import warm_boot_v2 as wb

# Import the proven protocol functions
from flash_hyp_exploit import fh_program, fh_wait_ack

log = wb.log
DEVINFO_IMG = os.path.join(_REPO_ROOT, "firmware", "devinfo_unlocked.bin")
SECTOR_SIZE = 512
# From toolkit partition_map.txt
DEVINFO_START_SECTOR = 287840
DEVINFO_SECTORS = 2048

def main():
    log.info("=" * 60)
    log.info("FLASH DEVINFO UNLOCKED")
    log.info("=" * 60)

    if not os.path.exists(DEVINFO_IMG):
        log.error("Missing: %s", DEVINFO_IMG)
        return 1

    devinfo = open(DEVINFO_IMG, "rb").read()
    log.info("devinfo_unlocked.bin: %d bytes, byte 0x0D=0x%02x", len(devinfo), devinfo[0x0D])
    if devinfo[0x0D] != 0x01:
        log.error("byte 0x0D is not 0x01 — this is NOT the unlocked version!")
        return 1

    # Step 1: Exploit
    log.info("[STEP 1] Running CVE-2026-25262 exploit...")
    if not wb.run_exploit():
        log.error("Exploit failed")
        return 1
    log.info("Firehose loaded")

    # Step 2: Write devinfo
    num_sectors = len(devinfo) // SECTOR_SIZE
    log.info("[STEP 2] Writing devinfo_unlocked to sector %d (%d sectors)...",
             DEVINFO_START_SECTOR, num_sectors)
    if not fh_program(DEVINFO_START_SECTOR, num_sectors, devinfo, label="devinfo"):
        log.error("devinfo write FAILED")
        return 1

    log.info("=" * 60)
    log.info("DEVINFO UNLOCKED SUCCESSFULLY!")
    log.info("Remove D+ short and power cycle.")
    log.info("Hold vol-down for fastboot — should show unlocked: true")
    log.info("=" * 60)
    return 0

if __name__ == "__main__":
    sys.exit(main())
