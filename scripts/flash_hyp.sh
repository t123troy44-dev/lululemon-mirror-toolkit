#!/bin/bash
# Lululemon Mirror Gen 1 — HYP Recovery Script
# Recovers a mirror bricked by flashing wrong/test-signed HYP
# Requires: bkerler edl, device in EDL mode, hyp_oem.img

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HYP_IMG="${1:-$SCRIPT_DIR/../firmware/hyp_oem.img}"

echo "============================================"
echo " Lululemon Mirror Gen 1 — HYP Recovery"
echo "============================================"

if [ ! -f "$HYP_IMG" ]; then
    echo "ERROR: HYP image not found: $HYP_IMG"
    echo "Usage: $0 [path/to/hyp_oem.img]"
    exit 1
fi

SIZE=$(stat -c%s "$HYP_IMG" 2>/dev/null || stat -f%z "$HYP_IMG")
if [ "$SIZE" != "524288" ]; then
    echo "ERROR: HYP image is $SIZE bytes, expected 524288 (512 KB)"
    exit 1
fi

MD5=$(md5sum "$HYP_IMG" | awk '{print $1}')
echo "Image: $HYP_IMG"
echo "Size:  $SIZE bytes (OK)"
echo "MD5:   $MD5"

EXPECTED_MD5="f1c864f92c31cdebb5c30a4c7733902c"
if [ "$MD5" = "$EXPECTED_MD5" ]; then
    echo "MD5:   VERIFIED (matches known OEM HYP)"
else
    echo ""
    echo "WARNING: MD5 does not match known OEM HYP ($EXPECTED_MD5)"
    echo "This may be a different firmware version. Proceed with caution."
    read -p "Continue anyway? (y/N) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

echo ""
if ! lsusb | grep -q "05c6:9008"; then
    echo "ERROR: No Qualcomm EDL device found (05c6:9008)"
    echo "Connect mirror with D+ short to enter EDL mode"
    exit 1
fi
echo "Device found in EDL mode."

echo ""
echo "[1/4] Backing up current hyp partition..."
BACKUP_DIR="/tmp/hyp-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
sudo edl r hyp "$BACKUP_DIR/hyp_before.img"
sudo edl r hypbak "$BACKUP_DIR/hypbak_before.img"
echo "  Backed up to $BACKUP_DIR/"

echo ""
echo "[2/4] Flashing OEM HYP to hyp partition..."
sudo edl w hyp "$HYP_IMG"

echo ""
echo "[3/4] Flashing OEM HYP to hypbak partition..."
sudo edl w hypbak "$HYP_IMG"

echo ""
echo "[4/4] Verifying flash..."
sudo edl r hyp "/tmp/hyp_verify.img"
VERIFY_MD5=$(md5sum /tmp/hyp_verify.img | awk '{print $1}')
rm -f /tmp/hyp_verify.img

if [ "$VERIFY_MD5" = "$MD5" ]; then
    echo "  VERIFIED: hyp partition matches image"
else
    echo "  ERROR: Verification failed! hyp=$VERIFY_MD5, expected=$MD5"
    echo "  Backups at $BACKUP_DIR/ — do NOT power cycle!"
    exit 1
fi

echo ""
echo "============================================"
echo " HYP Recovery COMPLETE"
echo "============================================"
echo ""
echo "Remove D+ short adapter, then power cycle the mirror."
echo "It should boot normally: PBL > SBL1 > TZ > HYP > ABOOT > Android"
echo ""
echo "If it does not boot, the issue may be elsewhere."
echo "Backups saved to: $BACKUP_DIR/"
