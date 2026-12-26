#!/usr/bin/env python3
"""
Flash rooted system image to Lululemon Mirror via CVE-2026-25262 exploit + firehose.

Flashes system-rooted.bin (with adsprpc.ko root module + ADB keys) to the system
partition, along with stock boot.img and locked devinfo. This gives root + ADB
without any bootloader unlock.

System partition: sector 289888, 2516584 sectors (~1.2GB)
"""
import sys
import os
import time
import hashlib

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
import warm_boot_v2 as wb

log = wb.log

SYSTEM_START_SECTOR = 289888
SYSTEM_SECTORS = 2516584
BOOT_START_SECTOR = 156768
BOOT_SECTORS = 65536
DEVINFO_START_SECTOR = 287840
DEVINFO_SECTORS = 2048
SECTOR_SIZE = 512
MAX_PAYLOAD = 16384

SYSTEM_IMG = os.path.join(_REPO_ROOT, "firmware", "system-rooted.bin")
BOOT_IMG = os.path.join(_REPO_ROOT, "firmware", "boot.bin")
DEVINFO_IMG = os.path.join(_REPO_ROOT, "firmware", "devinfo.bin")

BOOT_MD5 = "c7d2aaa5def1ef1edeb494ecb69acfef"
DEVINFO_MD5 = "e9623179a586885ee86e36decb3fdec7"


def fh_wait_ack(timeout_ms=10000, label=""):
    rdata = b""
    deadline = time.time() + timeout_ms / 1000.0
    while time.time() < deadline:
        resp = wb.ur(2000)
        if resp:
            rdata += resp
            text = rdata.decode("utf-8", errors="replace")
            if 'response value="ACK"' in text:
                log.info("%s ACK", label)
                return True
            if 'response value="NAK"' in text:
                log.error("%s NAK: %s", label, text[:300])
                return False
    log.error("%s timeout (%d bytes received)", label, len(rdata))
    return False


def fh_program_chunked(start_sector, data, label="", chunk_sectors=2048):
    """Write large data in chunks to avoid firehose timeouts.
    Each chunk is a separate program command for chunk_sectors sectors (1MB).
    """
    total_sectors = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE
    total_bytes = total_sectors * SECTOR_SIZE

    if len(data) < total_bytes:
        data = data + b'\x00' * (total_bytes - len(data))

    offset = 0
    sector_offset = 0
    chunk_num = 0
    total_chunks = (total_sectors + chunk_sectors - 1) // chunk_sectors
    start_time = time.time()

    while sector_offset < total_sectors:
        remaining = total_sectors - sector_offset
        this_chunk = min(chunk_sectors, remaining)
        this_bytes = this_chunk * SECTOR_SIZE

        chunk_data = data[offset:offset + this_bytes]
        cur_sector = start_sector + sector_offset

        xml = ('<?xml version="1.0" ?><data>\n'
               '<program SECTOR_SIZE_IN_BYTES="%d"'
               ' num_partition_sectors="%d"'
               ' physical_partition_number="0"'
               ' start_sector="%d"'
               '/>\n</data>' % (SECTOR_SIZE, this_chunk, cur_sector))

        wb.drain()
        wb.uw(xml.encode())

        if not fh_wait_ack(label="[%s] chunk %d/%d cmd" % (label, chunk_num+1, total_chunks)):
            return False

        # Send data in MAX_PAYLOAD pieces
        doff = 0
        while doff < this_bytes:
            wlen = min(this_bytes - doff, MAX_PAYLOAD)
            piece = chunk_data[doff:doff + wlen]
            if wlen % SECTOR_SIZE != 0:
                padded = ((wlen // SECTOR_SIZE) + 1) * SECTOR_SIZE
                piece = piece + b'\x00' * (padded - len(piece))
            wb.uw(piece)
            wb.uw(b'')  # ZLP
            doff += wlen

        if not fh_wait_ack(timeout_ms=30000, label="[%s] chunk %d/%d data" % (label, chunk_num+1, total_chunks)):
            return False

        offset += this_bytes
        sector_offset += this_chunk
        chunk_num += 1

        # Progress
        elapsed = time.time() - start_time
        pct = 100.0 * sector_offset / total_sectors
        mb_done = offset / (1024*1024)
        mb_total = total_bytes / (1024*1024)
        if elapsed > 0:
            speed = mb_done / elapsed
            eta = (mb_total - mb_done) / speed if speed > 0 else 0
            log.info("[%s] %.1f%% (%.0f/%.0f MB, %.1f MB/s, ETA %.0fs)",
                     label, pct, mb_done, mb_total, speed, eta)

    log.info("[%s] program complete: %d sectors written", label, total_sectors)
    return True


def fh_program(start_sector, num_sectors, data, label=""):
    """Write raw data to eMMC via firehose (small partitions)."""
    total_bytes = num_sectors * SECTOR_SIZE
    if len(data) < total_bytes:
        data = data + b'\x00' * (total_bytes - len(data))

    xml = ('<?xml version="1.0" ?><data>\n'
           '<program SECTOR_SIZE_IN_BYTES="%d"'
           ' num_partition_sectors="%d"'
           ' physical_partition_number="0"'
           ' start_sector="%d"'
           '/>\n</data>' % (SECTOR_SIZE, num_sectors, start_sector))

    log.info("[%s] program: sector=%d count=%d (%d bytes)",
             label, start_sector, num_sectors, total_bytes)

    wb.drain()
    wb.uw(xml.encode())

    if not fh_wait_ack(label="[%s] program-cmd" % label):
        return False

    offset = 0
    while offset < total_bytes:
        wlen = min(total_bytes - offset, MAX_PAYLOAD)
        chunk = data[offset:offset + wlen]
        if wlen % SECTOR_SIZE != 0:
            padded = ((wlen // SECTOR_SIZE) + 1) * SECTOR_SIZE
            chunk = chunk + b'\x00' * (padded - len(chunk))
        wb.uw(chunk)
        wb.uw(b'')  # ZLP
        offset += wlen

    if not fh_wait_ack(timeout_ms=15000, label="[%s] program-data" % label):
        return False

    log.info("[%s] program complete", label)
    return True


def main():
    log.info("=" * 60)
    log.info("FLASH ROOTED SYSTEM — CVE-2026-25262 exploit + firehose")
    log.info("  system-rooted.bin -> system partition (1.2GB)")
    log.info("  stock boot.bin -> boot partition")
    log.info("  stock devinfo.bin -> devinfo partition (locked)")
    log.info("=" * 60)

    # Verify images exist
    for img, name in [(SYSTEM_IMG, "system"), (BOOT_IMG, "boot"), (DEVINFO_IMG, "devinfo")]:
        if not os.path.exists(img):
            log.error("Missing %s image: %s", name, img)
            return 1

    # Verify boot and devinfo checksums
    boot_data = open(BOOT_IMG, "rb").read()
    boot_md5 = hashlib.md5(boot_data).hexdigest()
    log.info("Boot image: %s (%d bytes, MD5: %s)", BOOT_IMG, len(boot_data), boot_md5)
    if boot_md5 != BOOT_MD5:
        log.warning("Boot MD5 mismatch! Expected %s", BOOT_MD5)

    devinfo_data = open(DEVINFO_IMG, "rb").read()
    devinfo_md5 = hashlib.md5(devinfo_data).hexdigest()
    log.info("Devinfo: %s (%d bytes, MD5: %s)", DEVINFO_IMG, len(devinfo_data), devinfo_md5)
    if devinfo_md5 != DEVINFO_MD5:
        log.warning("Devinfo MD5 mismatch! Expected %s", DEVINFO_MD5)

    system_size = os.path.getsize(SYSTEM_IMG)
    log.info("System image: %s (%d bytes = %.1f MB)", SYSTEM_IMG, system_size, system_size/(1024*1024))

    # === Run exploit ===
    log.info("\n[STEP 1] Running CVE-2026-25262 exploit...")
    if not wb.run_exploit():
        log.error("EXPLOIT FAILED")
        return 1
    log.info("Exploit SUCCESS — firehose loaded")

    # === Flash devinfo (locked, stock) ===
    log.info("\n[STEP 2] Flashing stock LOCKED devinfo...")
    if not fh_program(DEVINFO_START_SECTOR, DEVINFO_SECTORS, devinfo_data, label="devinfo"):
        log.error("FAILED to write devinfo!")
        return 1

    # === Flash boot (stock, signed) ===
    log.info("\n[STEP 3] Flashing stock boot.img...")
    if not fh_program(BOOT_START_SECTOR, BOOT_SECTORS, boot_data, label="boot"):
        log.error("FAILED to write boot!")
        return 1

    # === Flash system (rooted) ===
    log.info("\n[STEP 4] Flashing rooted system image (THIS WILL TAKE A WHILE)...")
    log.info("  Reading system image into memory...")
    system_data = open(SYSTEM_IMG, "rb").read()
    system_md5 = hashlib.md5(system_data).hexdigest()
    log.info("  System MD5: %s (%d bytes)", system_md5, len(system_data))

    if not fh_program_chunked(SYSTEM_START_SECTOR, system_data, label="system"):
        log.error("FAILED to write system!")
        return 1

    log.info("\n" + "=" * 60)
    log.info("ALL PARTITIONS FLASHED SUCCESSFULLY")
    log.info("  devinfo: stock (locked)")
    log.info("  boot:    stock (signed)")
    log.info("  system:  ROOTED (adsprpc.ko + ADB keys)")
    log.info("")
    log.info("Power cycle the mirror (remove power, wait 5s, reconnect).")
    log.info("After boot, ADB should authorize automatically.")
    log.info("  adb devices          # should show 'device' not 'unauthorized'")
    log.info("  adb shell getenforce # should show 'Permissive'")
    log.info("  adb shell cat /proc/modules  # should show mirror_root")
    log.info("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())
