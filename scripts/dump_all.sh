#!/bin/bash
# Lululemon Mirror Gen 1 — Full eMMC Backup Script
# Dumps all 29 partitions + GPT tables + rawprogram0.xml
# Requires: bkerler edl (pip3 install edl), device in EDL mode (05c6:9008)

set -e

OUTDIR="${1:-./mirror-backup-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUTDIR"

echo "============================================"
echo " Lululemon Mirror Gen 1 — Full Backup"
echo "============================================"
echo "Output: $OUTDIR"
echo ""

# Check device is in EDL
if ! lsusb | grep -q "05c6:9008"; then
    echo "ERROR: No Qualcomm EDL device found (05c6:9008)"
    echo "Connect mirror with D+ short to enter EDL mode"
    exit 1
fi

echo "[1/3] Dumping all partitions + rawprogram0.xml..."
sudo edl rl "$OUTDIR/" --genxml

echo ""
echo "[2/3] Generating checksums..."
cd "$OUTDIR"
md5sum *.bin > checksums.md5

echo ""
echo "[3/3] Verifying critical partitions..."
echo "Partition sizes:"
ls -la *.bin | awk "{printf \"  %-20s %10d bytes\n\", \$NF, \$5}"

echo ""
echo "Primary/backup consistency check:"
for part in sbl1 rpm tz hyp; do
    PRIMARY=$(md5sum ${part}.bin | awk "{print \$1}")
    BACKUP=$(md5sum ${part}bak.bin | awk "{print \$1}")
    if [ "$PRIMARY" = "$BACKUP" ]; then
        echo "  $part / ${part}bak: MATCH ($PRIMARY)"
    else
        echo "  WARNING: $part / ${part}bak MISMATCH!"
        echo "    $part:    $PRIMARY"
        echo "    ${part}bak: $BACKUP"
    fi
done

echo ""
echo "============================================"
echo " Backup complete: $OUTDIR"
echo " $(ls *.bin | wc -l) partition images"
echo " $(du -sh . | awk {print }) total"
echo "============================================"
echo ""
echo "OPTIONAL: Full raw eMMC image (includes GPT headers, padding, hidden areas):"
echo "  sudo edl rf $OUTDIR/emmc_full_raw.bin"
