#!/usr/bin/env python3
"""Read GPT partition table from mirror via firehose to find system partition offset."""
import sys, os, struct, uuid

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "exploit"))
sys.path.insert(0, os.path.join(_SCRIPT_DIR, "..", "flash"))
from flash_hyp_exploit import fh_wait_ack
import warm_boot_v2 as wb

SECTOR_SIZE = 512

def fh_read(start_sector, num_sectors, outfile):
    """Read sectors from eMMC via firehose."""
    xml = (x3cx3fxml version=1.0 ?x3ex3cdatax3en
           x3cread SECTOR_SIZE_IN_BYTES=%d
            num_partition_sectors=%d
            physical_partition_number=0
            start_sector=%d
           /x3enx3c/datax3e % (SECTOR_SIZE, num_sectors, start_sector))
    
    wb.drain()
    wb.uw(xml.encode())
    
    expected = num_sectors * SECTOR_SIZE
    data = b""
    import time
    deadline = time.time() + 30
    while len(data) < expected and time.time() < deadline:
        chunk = wb.ur(5000)
        if chunk:
            data += chunk
    
    # Strip trailing XML response
    if b"\x3cresponse" in data:
        idx = data.index(b"\x3cresponse")
        data = data[:idx]
    
    with open(outfile, "wb") as f:
        f.write(data[:expected])
    return len(data) >= expected

def parse_gpt(filename):
    """Parse GPT header and entries."""
    with open(filename, "rb") as f:
        raw = f.read()
    
    # GPT header at LBA 1 (offset 512)
    hdr = raw[512:512+92]
    sig = hdr[:8]
    if sig != b"EFI PART":
        print("ERROR: No GPT signature found")
        return
    
    num_entries = struct.unpack_from("\x3cI", hdr, 80)[0]
    entry_size = struct.unpack_from("\x3cI", hdr, 84)[0]
    entries_start_lba = struct.unpack_from("\x3cQ", hdr, 72)[0]
    
    print(f"GPT: {num_entries} entries, {entry_size}B each, starting LBA {entries_start_lba}")
    
    # Entries start at LBA 2 (offset 1024) typically
    entries_offset = entries_start_lba * SECTOR_SIZE
    
    for i in range(min(num_entries, 128)):
        offset = entries_offset + i * entry_size
        if offset + entry_size > len(raw):
            break
        
        entry = raw[offset:offset + entry_size]
        type_guid = entry[:16]
        
        if type_guid == b"\x00" * 16:
            continue
        
        unique_guid = entry[16:32]
        first_lba = struct.unpack_from("\x3cQ", entry, 32)[0]
        last_lba = struct.unpack_from("\x3cQ", entry, 40)[0]
        name_raw = entry[56:128]
        name = name_raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        
        num_sectors = last_lba - first_lba + 1
        size_mb = (num_sectors * SECTOR_SIZE) / (1024 * 1024)
        
        print(f"  {name:20s}  sector={first_lba:>10d}  count={num_sectors:>10d}  size={size_mb:>8.1f}MB")

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--read", action="store_true", help="Read GPT from device via firehose")
    p.add_argument("--file", default="/tmp/gpt_raw.bin", help="GPT file to parse")
    args = p.parse_args()
    
    if args.read:
        print("Reading GPT (first 34 sectors)...")
        ok = fh_read(0, 34, args.file)
        if ok:
            print(f"GPT written to {args.file}")
        else:
            print("WARNING: Incomplete read")
    
    parse_gpt(args.file)
