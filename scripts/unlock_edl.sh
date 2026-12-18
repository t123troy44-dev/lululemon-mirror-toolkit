#!/bin/bash
# Lululemon Mirror Gen 1 — Bootloader Unlock via EDL
# Patches devinfo partition to set is_unlocked=1
# After this, ABOOT skips boot.img signature verification
# Requires: bkerler edl, device in EDL mode

set -e

echo "============================================"
echo " Lululemon Mirror Gen 1 — EDL Unlock"
echo "============================================"
echo ""
echo "This patches the devinfo partition to unlock the bootloader."
echo "After unlock, ABOOT will skip boot.img verification,"
echo "allowing custom kernels, TWRP, and LineageOS."
echo ""
echo "WARNING: This wipes userdata on next boot (standard Android behavior)."
echo ""

if ! lsusb | grep -q "05c6:9008"; then
    echo "ERROR: No Qualcomm EDL device found (05c6:9008)"
    exit 1
fi
echo "Device found in EDL mode."

echo ""
echo "[1/4] Reading current devinfo..."
TMPDIR=$(mktemp -d)
sudo edl r devinfo "$TMPDIR/devinfo_original.bin"

MAGIC=$(xxd -l 13 -p "$TMPDIR/devinfo_original.bin" | xxd -r -p)
UNLOCK_BYTE=$(xxd -s 0x0D -l 1 -p "$TMPDIR/devinfo_original.bin")

echo "  Magic: $MAGIC"
echo "  is_unlocked (byte 0x0D): 0x$UNLOCK_BYTE"

if [ "$UNLOCK_BYTE" = "01" ]; then
    echo ""
    echo "Device is ALREADY UNLOCKED. Nothing to do."
    rm -rf "$TMPDIR"
    exit 0
fi

echo ""
echo "[2/4] Backing up original devinfo..."
cp "$TMPDIR/devinfo_original.bin" "$TMPDIR/devinfo_backup.bin"
echo "  Backup: $TMPDIR/devinfo_backup.bin"

echo ""
echo "[3/4] Patching devinfo (is_unlocked = 1)..."
cp "$TMPDIR/devinfo_original.bin" "$TMPDIR/devinfo_unlocked.bin"
printf '\x01' | dd of="$TMPDIR/devinfo_unlocked.bin" bs=1 seek=13 count=1 conv=notrunc 2>/dev/null

NEW_BYTE=$(xxd -s 0x0D -l 1 -p "$TMPDIR/devinfo_unlocked.bin")
echo "  is_unlocked now: 0x$NEW_BYTE"

echo ""
echo "[4/4] Flashing patched devinfo..."
sudo edl w devinfo "$TMPDIR/devinfo_unlocked.bin"

echo ""
echo "Verifying..."
sudo edl r devinfo "$TMPDIR/devinfo_verify.bin"
VERIFY_BYTE=$(xxd -s 0x0D -l 1 -p "$TMPDIR/devinfo_verify.bin")

if [ "$VERIFY_BYTE" = "01" ]; then
    echo "  VERIFIED: Bootloader is now UNLOCKED"
else
    echo "  ERROR: Verification failed! Byte 0x0D = 0x$VERIFY_BYTE"
    echo "  Original backup: $TMPDIR/devinfo_backup.bin"
    exit 1
fi

echo ""
echo "============================================"
echo " Bootloader Unlock COMPLETE"
echo "============================================"
echo ""
echo "On next boot, ABOOT will show ORANGE boot state"
echo "and skip boot.img signature verification."
echo ""
echo "You can now flash:"
echo "  - Custom boot.img (LineageOS kernel)"
echo "  - TWRP recovery"
echo "  - Custom system.img"
echo ""
echo "Original devinfo backup: $TMPDIR/devinfo_backup.bin"
