#!/usr/bin/env python3
"""
FULL PARTITION AUDIT — Read ALL boot-chain partitions from the broken mirror,
compare against golden dump, and optionally fix mismatches.

Reads the GPT from the device first to get correct partition offsets.
Then reads and verifies each partition against golden dump files.

SAFETY:
  - NEVER touches *bak partitions
  - Requires explicit --fix to write anything
  - Each fix is verified with a readback
"""
import sys, os, time, hashlib, argparse, struct

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "flash"))
import warm_boot_v2 as wb
from flash_hyp_exploit import fh_program, fh_read, fh_wait_ack

log = wb.log

SECTOR = 512
READ_CHUNK = 2048  # 1MB per read

GOLDEN_DIR = os.path.join(_REPO_ROOT, "firmware")
DEVINFO_UNLOCKED = os.path.join(_REPO_ROOT, "firmware", "devinfo_unlocked.bin")
HYP_OEM = os.path.join(_REPO_ROOT, "firmware", "hyp_oem.img")

# Partitions we want to audit (golden dump filename)
AUDIT_MAP = {
    "sbl1":     "sbl1.bin",
    "tz":       "tz.bin",
    "hyp":      "hyp.bin",
    "rpm":      "rpm.bin",
    "aboot":    "aboot.bin",
    "boot":     "boot.bin",
    "recovery": "recovery.bin",
    "devinfo":  "devinfo.bin",
    "system":   "system.bin",
    "misc":     "misc.bin",
    "modem":    "modem.bin",
}

BOOT_CHAIN = ["sbl1", "tz", "hyp", "rpm", "aboot", "boot", "devinfo"]
SECONDARY = ["system", "misc", "recovery", "modem"]
SKIP_BAK = {"sbl1bak", "rpmbak", "tzbak", "hypbak", "abootbak"}


def md5(data):
    return hashlib.md5(data).hexdigest()


def parse_gpt(gpt_data):
    """Parse GPT entries from raw sector data. Returns dict of name -> (start, count)."""
    parts = {}
    # GPT header at LBA 1 (offset 512), entries start at LBA 2 (offset 1024)
    # But we read from sector 0, so offset = 0 is LBA 0
    # Actually, we read sectors 0-33 (GPT header + entries)
    # Header at sector 1 (offset 512)
    hdr = gpt_data[512:512+92]
    if hdr[:8] != b"EFI PART":
        log.error("No valid GPT header found!")
        return parts
    
    entry_start_lba = struct.unpack("<Q", hdr[72:80])[0]
    num_entries = struct.unpack("<I", hdr[80:84])[0]
    entry_size = struct.unpack("<I", hdr[84:88])[0]
    
    log.info("GPT: %d entries, entry_size=%d, entries_start_lba=%d", num_entries, entry_size, entry_start_lba)
    
    entries_offset = entry_start_lba * SECTOR
    for i in range(min(num_entries, 128)):
        offset = entries_offset + i * entry_size
        if offset + entry_size > len(gpt_data):
            break
        entry = gpt_data[offset:offset+entry_size]
        
        type_guid = entry[:16]
        if type_guid == b"\x00" * 16:
            break
        
        first_lba = struct.unpack("<Q", entry[32:40])[0]
        last_lba = struct.unpack("<Q", entry[40:48])[0]
        name = entry[56:].decode("utf-16le", errors="ignore").rstrip("\x00")
        
        count = last_lba - first_lba + 1
        parts[name] = (first_lba, count)
        
    return parts


def read_partition(name, sector, count, max_bytes=None):
    total = count * SECTOR
    if max_bytes and max_bytes < total:
        total = max_bytes
        count = (total + SECTOR - 1) // SECTOR
    
    log.info("READ %s: sector %d, %d sectors (%.1f MB)", name, sector, count, total/1048576)
    
    if count <= READ_CHUNK:
        data = fh_read(sector, count, label="read-%s" % name)
        if data and len(data) >= total:
            return data[:total]
        log.error("  read %s FAILED", name)
        return None
    
    result = b""
    offset = 0
    cn = 0
    while offset < count:
        this = min(READ_CHUNK, count - offset)
        cn += 1
        chunk = fh_read(sector + offset, this, label="r-%s-%d" % (name, cn))
        if chunk is None:
            log.error("  read %s chunk %d FAILED", name, cn)
            return None
        result += chunk
        offset += this
        if cn % 10 == 0:
            log.info("  %s: %d/%d sectors (%.0f%%)", name, offset, count, 100*offset/count)
    
    return result[:total]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fix", action="store_true", help="Flash mismatched partitions")
    parser.add_argument("--use-adb-boot", action="store_true", help="Use boot-stock-adb-v2.img for boot")
    parser.add_argument("--use-primary-aboot", action="store_true", help="Use primary aboot.bin from golden dump")
    parser.add_argument("--skip-large", action="store_true", help="Skip modem/recovery")
    parser.add_argument("--boot-chain-only", action="store_true", help="Only check sbl1,tz,hyp,rpm,aboot,boot,devinfo")
    parser.add_argument("--firmware-dir", default=os.path.join(_REPO_ROOT, "firmware"),
                        help="Directory containing golden dump firmware files")
    args = parser.parse_args()

    global GOLDEN_DIR, DEVINFO_UNLOCKED, HYP_OEM
    GOLDEN_DIR = args.firmware_dir
    DEVINFO_UNLOCKED = os.path.join(args.firmware_dir, "devinfo_unlocked.bin")
    HYP_OEM = os.path.join(args.firmware_dir, "hyp_oem.img")

    log.info("=" * 70)
    log.info("FULL PARTITION AUDIT%s", " & FIX" if args.fix else "")
    log.info("=" * 70)

    # Run exploit
    log.info("\n[EXPLOIT] Running CVE-2026-25262...")
    if not wb.run_exploit():
        log.error("EXPLOIT FAILED")
        return 1
    log.info("Firehose loaded\n")

    # Step 1: Read GPT from device
    log.info("[STEP 1] Reading GPT from device...")
    gpt_sectors = 34  # LBA 0-33 covers MBR + GPT header + 128 entries
    gpt_data = fh_read(0, gpt_sectors, label="read-gpt")
    if gpt_data is None or len(gpt_data) < gpt_sectors * SECTOR:
        log.error("Failed to read GPT!")
        return 1
    
    device_parts = parse_gpt(gpt_data)
    log.info("Found %d partitions on device:", len(device_parts))
    for name, (start, count) in sorted(device_parts.items(), key=lambda x: x[1][0]):
        size_mb = count * SECTOR / 1048576
        log.info("  %-15s sector %10d  %10d sectors  (%.1f MB)", name, start, count, size_mb)
    
    # Determine check list
    check_list = list(BOOT_CHAIN)
    if not args.boot_chain_only:
        for p in SECONDARY:
            if args.skip_large and p in ("modem", "recovery"):
                continue
            check_list.append(p)
    
    # Pre-compute golden references
    golden_refs = {}
    for name in check_list:
        golden_file = AUDIT_MAP.get(name)
        if golden_file is None:
            continue
        
        gpath = os.path.join(GOLDEN_DIR, golden_file)
        
        # Special overrides
        if name == "boot" and args.use_adb_boot:
            gpath = os.path.join(_REPO_ROOT, "firmware", "boot-stock-adb-v2.img")
        elif name == "aboot":
            if args.use_primary_aboot:
                gpath = os.path.join(GOLDEN_DIR, "aboot.bin")
            else:
                gpath = os.path.join(GOLDEN_DIR, "abootbak.bin")
        elif name == "hyp":
            gpath = HYP_OEM
        elif name == "devinfo":
            gpath = DEVINFO_UNLOCKED
        
        if os.path.exists(gpath):
            with open(gpath, "rb") as f:
                ref_data = f.read()
            golden_refs[name] = {"md5": md5(ref_data), "path": gpath, "size": len(ref_data)}
            log.info("REF %-12s md5=%s  %s", name, golden_refs[name]["md5"], os.path.basename(gpath))
        else:
            log.error("MISSING ref: %s", gpath)

    # Also note both aboot MD5s for comparison
    aboot_primary = os.path.join(GOLDEN_DIR, "aboot.bin")
    aboot_backup = os.path.join(GOLDEN_DIR, "abootbak.bin")
    aboot_primary_md5 = md5(open(aboot_primary, "rb").read()) if os.path.exists(aboot_primary) else None
    aboot_backup_md5 = md5(open(aboot_backup, "rb").read()) if os.path.exists(aboot_backup) else None

    # Step 2: Read and verify each partition
    log.info("\n[STEP 2] Reading and verifying partitions...")
    results = {}
    
    for name in check_list:
        if name not in device_parts:
            log.error("  %s: NOT FOUND in device GPT!", name)
            results[name] = {"status": "NOT_FOUND"}
            continue
        
        sector, count = device_parts[name]
        
        # For system, only read first 1MB for quick verify
        max_bytes = None
        if name == "system":
            max_bytes = 1048576
        
        log.info("\n--- %s ---", name.upper())
        data = read_partition(name, sector, count, max_bytes=max_bytes)
        if data is None:
            results[name] = {"status": "READ_FAIL", "device_md5": None}
            continue
        
        dev_md5 = md5(data)
        ref = golden_refs.get(name)
        
        if ref is None:
            results[name] = {"status": "NO_REF", "device_md5": dev_md5}
            log.info("  %s: device md5=%s (no reference)", name, dev_md5)
            continue
        
        # For system, only compare first N bytes
        if name == "system" and max_bytes:
            ref_data_trimmed = open(ref["path"], "rb").read(max_bytes)
            ref_md5_trimmed = md5(ref_data_trimmed)
            match = dev_md5 == ref_md5_trimmed
            ref_md5_used = ref_md5_trimmed
        else:
            # Compare against ref, but only up to partition size
            part_size = count * SECTOR
            with open(ref["path"], "rb") as f:
                ref_data = f.read(part_size)
            ref_md5_used = md5(ref_data)
            match = dev_md5 == ref_md5_used
        
        results[name] = {
            "status": "MATCH" if match else "MISMATCH",
            "device_md5": dev_md5,
            "ref_md5": ref_md5_used,
            "ref_path": ref["path"],
            "sector": sector,
            "count": count,
        }
        
        if match:
            log.info("  %s: MATCH (md5=%s)", name, dev_md5)
        else:
            log.warning("  %s: *** MISMATCH ***", name)
            log.warning("    device:   %s", dev_md5)
            log.warning("    expected: %s (%s)", ref_md5_used, os.path.basename(ref["path"]))
            
            if name == "aboot":
                if dev_md5 == aboot_primary_md5:
                    log.info("    → matches PRIMARY aboot.bin from golden dump")
                elif dev_md5 == aboot_backup_md5:
                    log.info("    → matches BACKUP abootbak.bin from golden dump")
                else:
                    log.warning("    → matches NEITHER primary nor backup aboot!")
            
            log.info("    first 64 bytes: %s", data[:64].hex())
        
        # Special: devinfo unlock check
        if name == "devinfo" and data and len(data) > 0x0D:
            val = data[0x0D]
            status = "UNLOCKED" if val == 1 else "LOCKED" if val == 0 else "UNKNOWN(0x%02X)" % val
            log.info("  devinfo byte 0x0D = 0x%02X → %s", val, status)
        
        # Special: misc BCB check
        if name == "misc" and data:
            bcb = data[:2048]
            cmd = bcb[:32].rstrip(b"\x00").decode("ascii", errors="replace")
            status_str = bcb[32:64].rstrip(b"\x00").decode("ascii", errors="replace")
            recov = bcb[64:1088].rstrip(b"\x00").decode("ascii", errors="replace")
            if cmd or status_str or recov:
                log.info("  misc BCB: cmd=[%s] status=[%s] recovery=[%s]", cmd, status_str, recov[:80])
            else:
                log.info("  misc BCB: empty (normal)")

    # === SUMMARY ===
    log.info("\n" + "=" * 70)
    log.info("AUDIT SUMMARY")
    log.info("=" * 70)
    
    mismatches = []
    for name in check_list:
        r = results.get(name, {"status": "UNKNOWN"})
        icon = "OK" if r["status"] == "MATCH" else "!!" if r["status"] == "MISMATCH" else "??"
        line = "  [%s] %-12s %s" % (icon, name, r["status"])
        if r.get("device_md5"):
            line += "  device=%s" % r["device_md5"]
        if r.get("ref_md5") and r["status"] == "MISMATCH":
            line += "  expected=%s" % r["ref_md5"]
        log.info(line)
        if r["status"] == "MISMATCH":
            mismatches.append(name)
    
    if not mismatches:
        log.info("\nALL PARTITIONS MATCH!")
        return 0
    
    log.info("\nMISMATCHES: %s", ", ".join(mismatches))
    
    if not args.fix:
        log.info("Run with --fix to flash corrections.")
        return 1
    
    # === FIX ===
    log.info("\n[FIX] Flashing mismatched partitions...")
    
    for name in mismatches:
        if name in SKIP_BAK:
            log.info("  skip %s: backup partition", name)
            continue
        if name == "system":
            log.info("  skip system: use flash_system.py for full 1.2GB flash")
            continue
        if name == "modem":
            log.info("  skip modem: 64MB flash needs separate confirmation")
            continue
        
        r = results[name]
        ref_info = golden_refs.get(name)
        if ref_info is None:
            continue
        
        sector = r["sector"]
        count = r["count"]
        
        log.info("  FLASH %s from %s (sector %d, %d sectors)...", name, os.path.basename(ref_info["path"]), sector, count)
        ref_data = open(ref_info["path"], "rb").read(count * SECTOR)
        
        # Pad if needed
        target = count * SECTOR
        if len(ref_data) < target:
            ref_data += b"\x00" * (target - len(ref_data))
        
        ok = fh_program(sector, count, ref_data, label="fix-%s" % name)
        if not ok:
            log.error("  FLASH %s FAILED!", name)
            continue
        
        # Verify
        verify = fh_read(sector, count, label="vfy-%s" % name)
        if verify:
            verify_md5 = md5(verify[:len(ref_data)])
            if verify_md5 == ref_info["md5"]:
                log.info("  %s: VERIFIED after fix (%s)", name, verify_md5)
            else:
                log.error("  %s: VERIFY FAILED! got=%s expected=%s", name, verify_md5, ref_info["md5"])
        else:
            log.error("  %s: could not read back for verify", name)
    
    log.info("\n[DONE] Audit complete.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
