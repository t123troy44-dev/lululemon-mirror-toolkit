# Lululemon Mirror Gen 1 — Community Recovery & Modding Toolkit

> **For the Lemon Glass community.** Everything you need to back up, recover, unlock, and run LineageOS on the Lululemon Studio Mirror Gen 1.

## What This Is

The Lululemon Studio Mirror Gen 1 is an Android-based fitness mirror built on:
- **SoC**: Qualcomm APQ8016E / MSM8916 (Snapdragon 410)
- **Board**: IFC-6309 by Inforce Computing
- **Manufacturer**: Curiouser Products Inc. (acquired by Lululemon)
- **Model**: RevP18, FCC ID 2AOSD-RLSYM1R0

With Lululemon shutting down the mirror service, these devices are bricks without custom firmware. This toolkit gives you everything to bring them back to life.

---

## Table of Contents

1. [EDL Mode Entry](#1-edl-mode-entry)
2. [Installing Tools](#2-installing-tools)
3. [Full Backup (DO THIS FIRST)](#3-full-backup)
4. [Boot Chain & What's Signed](#4-boot-chain)
5. [Common Brick Recovery](#5-common-brick-recovery)
6. [Bootloader Unlock](#6-bootloader-unlock)
7. [LineageOS Path](#7-lineageos-path)
8. [Hardware Reference](#8-hardware-reference)
9. [Critical Safety Rules](#9-critical-safety-rules)
10. [Files In This Toolkit](#10-files-in-this-toolkit)

---

## 1. EDL Mode Entry

EDL (Emergency Download) mode is Qualcomm's lowest-level recovery mode. The PBL (Primary Boot Loader) in ROM enters EDL when it detects a D+ short on the USB data line.

### What you need
- USB-A cable to the mirror's USB port
- A way to short D+ to ground (a modified USB cable with D+ wire exposed, or a D+ short adapter)
- A Linux computer (tested on Ubuntu 22.04)

### Procedure

1. **Power off** the mirror completely (unplug power)
2. **Short D+** on the USB cable (D+ is pin 3 on USB-A, the second data pin)
3. **Connect USB** cable to your Linux computer
4. **Connect power** to the mirror
5. **Wait 2-3 seconds**, then **remove the D+ short**
6. **Verify** on your computer:

```bash
lsusb | grep 9008
# Should show: Bus XXX Device XXX: ID 05c6:9008 Qualcomm, Inc. Gobi Wireless Modem (QDL mode)
```

If you see `05c6:9008`, you're in EDL mode. The mirror screen stays black — that's normal.

### Troubleshooting
- **No device**: Check USB cable, try a different port. Some USB hubs don't work.
- **Wrong device ID**: Make sure D+ short was applied BEFORE power. If the mirror booted normally, power off and retry.
- **Intermittent**: The timing matters. Short D+ first, then power. Hold the short for 2-3 seconds after power.

---

## 2. Installing Tools

### bkerler edl (Qualcomm EDL/Firehose tool)

```bash
# Install via pip
pip3 install edl

# Or clone from source
git clone https://github.com/bkerler/edl.git
cd edl
pip3 install .
```

### udev rules (Linux)

Create `/etc/udev/rules.d/51-edl.rules`:
```
SUBSYSTEM=="usb", ATTR{idVendor}=="05c6", ATTR{idProduct}=="9008", MODE="0666"
SUBSYSTEM=="usb", ATTR{idVendor}=="18d1", ATTR{idProduct}=="d00d", MODE="0666"
```
Then: `sudo udevadm control --reload-rules && sudo udevadm trigger`

### Other tools
```bash
sudo apt-get install -y android-tools-adb android-tools-fastboot device-tree-compiler
```

---

## 3. Full Backup

**DO THIS BEFORE ANYTHING ELSE.** Back up every partition. You can always recover from a full backup.

### Quick backup (all partitions)
```bash
# Use the included script
./scripts/dump_all.sh /path/to/backup/

# Or manually
sudo edl rl /path/to/backup/ --genxml
cd /path/to/backup/
md5sum *.bin > checksums.md5
```

### Full raw eMMC image (optional, ~7.6 GB)
```bash
sudo edl rf /path/to/backup/emmc_full_raw.bin
```

This captures everything: GPT headers, partition gaps, hidden areas.

### Verify your backup
```bash
# Check primary/backup partition pairs match
md5sum sbl1.bin sbl1bak.bin     # Should match
md5sum rpm.bin rpmbak.bin       # Should match
md5sum tz.bin tzbak.bin         # Should match
md5sum hyp.bin hypbak.bin       # Should match

# Check HYP is OEM (not test-signed DragonBoard)
md5sum hyp.bin
# OEM HYP:          f1c864f92c31cdebb5c30a4c7733902c
# BAD DragonBoard:   d96d2d0e0c07d1bfd566cc36be959d1c  <-- DO NOT FLASH THIS
```

See `partition_map.txt` for the complete partition table with sector offsets.

---

## 4. Boot Chain

```
PBL (ROM, fuse-locked)
  └→ SBL1 (OEM signed) ─── md5: 4573b50bbe297165b4659a3a65c8d6fc
       └→ TZ (OEM signed) ─── md5: 7a8e2a218854119d445858bf1c079eb9
            ├→ HYP (OEM signed) ─── md5: f1c864f92c31cdebb5c30a4c7733902c
            └→ RPM (OEM signed) ─── md5: 4f895e16656313bd9f2eaa060151ab4b
                 └→ ABOOT (OEM signed) ─── md5: 58bbcab09335dc962a07fc9e55284dbb
                      └→ boot.img (verified ONLY when locked)
                           └→ system (no dm-verity enforcement)
```

### What's signed and must stay stock
Everything from SBL1 through ABOOT is signed by **"Curiouser Products Inc."** with RSA-2048 and verified by the secure boot fuses (QFPROM Auth_Enabled=1). These partitions **cannot be replaced** without breaking the boot chain:
- `sbl1` / `sbl1bak`
- `tz` / `tzbak`
- `hyp` / `hypbak`
- `rpm` / `rpmbak`
- `aboot` / `abootbak`

### What's replaceable
Once the bootloader is unlocked (see Section 6):
- `boot` — kernel + ramdisk + device tree (LineageOS kernel goes here)
- `recovery` — TWRP goes here
- `system` — LineageOS system image (no dm-verity enforcement even when locked)
- `userdata` — user data

---

## 5. Common Brick Recovery

### Bricked by bad HYP flash (most common)

**Symptoms**: Mirror stuck in EDL mode, won't boot past PBL. This happens when test-signed HYP (e.g., from DragonBoard 410c) is flashed to a secure-boot-fused device.

**Fix**: Flash the OEM HYP included in this toolkit:

```bash
# Use the included script (backs up current HYP first)
./scripts/flash_hyp.sh

# Or manually
sudo edl w hyp firmware/hyp_oem.img
sudo edl w hypbak firmware/hyp_oem.img
```

Then remove D+ short and power cycle. The mirror should boot normally.

### Bricked by bad ABOOT

```bash
# Flash the stock backup ABOOT
sudo edl r abootbak /tmp/abootbak.img
sudo edl w aboot /tmp/abootbak.img
```

### Bricked by bad boot.img

```bash
# Flash your backup boot image, or any compatible one
sudo edl w boot /path/to/boot_backup.bin
```

### Full factory restore

If you have a complete backup:
```bash
# Flash every critical partition from backup
for part in sbl1 rpm tz hyp aboot boot recovery system; do
    sudo edl w $part /path/to/backup/${part}.bin
done
```

---

## 6. Bootloader Unlock

Unlocking the bootloader lets you flash custom boot images (LineageOS kernel, TWRP) without signature checks.

### Method 1: Fastboot unlock (try first)

Boot the mirror into fastboot mode (hold VOL- during cold boot), then:

```bash
fastboot oem unlock
fastboot oem unlock-go
```

**Note**: The `unlock_ability` flag may be disabled. If you get "oem unlock is not allowed", use Method 2.

### Method 2: EDL devinfo patch (recommended)

```bash
# Use the included script
./scripts/unlock_edl.sh

# Or manually:
# 1. Read devinfo
sudo edl r devinfo /tmp/devinfo.bin

# 2. Check current state
xxd -s 0x0D -l 1 /tmp/devinfo.bin
# 00 = locked, 01 = unlocked

# 3. Patch is_unlocked byte (offset 0x0D) to 0x01
printf '\x01' | dd of=/tmp/devinfo.bin bs=1 seek=13 count=1 conv=notrunc

# 4. Write back
sudo edl w devinfo /tmp/devinfo.bin
```

After patching, ABOOT will print "Device is unlocked! Skipping verification..." and boot any kernel.

**Important**: Use `fastboot continue` to boot, NEVER `fastboot reboot`.

---

## 7. LineageOS Path

The mirror runs on MSM8916, one of the best-supported SoCs in the LineageOS ecosystem. All hardware has standard Qualcomm drivers.

### Quick path
1. **Unlock** bootloader (Section 6)
2. **Flash TWRP** recovery via EDL: `sudo edl w recovery twrp-mirror.img`
3. **Sideload LineageOS** via TWRP: `adb sideload lineage-*.zip`

### Building from source
A complete LineageOS device tree is available with:
- Full BoardConfig and device makefiles
- Kernel defconfig (3984 options from stock .config + LineageOS additions)
- Full device tree source (8307-line DTS decompiled from stock DTB)
- 335 vendor blobs extracted (151 MB)
- Audio, WiFi, BT, camera, display, sensor, and power configs
- SELinux policy, init scripts, fstab, framework overlays
- Build scripts, flash scripts, 86-point hardware test plan

### Key facts for porters
- **Android base**: 6.0.1 Marshmallow (API 23)
- **Kernel**: 3.10.49 (full .config included as `configs/mirror_defconfig`)
- **SELinux**: Permissive in stock (start permissive for bringup)
- **dm-verity**: Compiled but NOT enforced
- **Touch**: Synaptics DSX digitizer IS behind the mirror glass — Lululemon just never enabled it. LineageOS gets real touch input.
- **Display rotation**: 270 degrees (landscape panel mounted portrait)
- **No battery**: Wall-powered, always-on device

---

## 8. Hardware Reference

| Component | Detail |
|-----------|--------|
| **SoC** | APQ8016E / MSM8916 (Snapdragon 410, 4x Cortex-A53 1.2GHz) |
| **RAM** | 1 GB LPDDR3 |
| **Storage** | 8 GB eMMC |
| **Display** | JDI 1080p DSI panel (primary), ADV7533 DSI-to-HDMI bridge (secondary) |
| **Display rotation** | 270 degrees (landscape panel in portrait orientation) |
| **Camera** | OmniVision OV5640 (5MP) with autofocus |
| **Touch** | Synaptics DSX/RMI4 v21, I2C address 0x20 (behind mirror glass) |
| **WiFi** | Qualcomm WCN3620 Pronto (802.11 b/g/n, 2.4GHz) |
| **Bluetooth** | WCN3620 integrated (BT 4.1 + BLE) |
| **Ethernet** | SMSC LAN7500/7505 USB Gigabit (smsc75xx kernel module) |
| **Audio** | MSM8916 internal codec (Tombak), speakers built into frame |
| **Sensors** | MPU6050 (6-axis IMU), APDS9930 (proximity + ambient light), AK8963 (magnetometer), ADXL34x (accelerometer) |
| **LED** | RGB LED controller, I2C address 0x45 |
| **FPGA** | Lattice iCE40LP1K (disabled in device tree, leftover from reference board) |
| **PMIC** | PM8916 (4 SMPS + 20 LDOs) |
| **GPU** | Adreno 306 (OpenGL ES 3.0) |
| **USB** | Micro-USB, ConfigFS gadget (ADB, MTP, RNDIS) |

---

## 9. Critical Safety Rules

**These rules exist because someone (us) learned them the hard way.**

| Rule | Why |
|------|-----|
| **NEVER flash test-signed HYP** (e.g., DragonBoard 410c) to a secure-boot-fused mirror | Instant brick. PBL → SBL1 → TZ will reject the HYP and the boot chain stops. Recovery requires EDL + OEM HYP. |
| **NEVER `fastboot reboot`** | Use `fastboot continue` instead. `reboot` can cause issues with the mirror's boot flow. |
| **NEVER overwrite backup partitions** (sbl1bak, rpmbak, tzbak, hypbak, abootbak) | These are your factory recovery images. If you corrupt the primary AND the backup, you need an external firmware source. |
| **NEVER flash custom/experimental ABOOT** | ABOOT is TZ-authenticated. A bad ABOOT means the boot chain stops at TZ. Use only the stock Lululemon ABOOT. |
| **NEVER erase or zero the hyp partition** | A zeroed HYP is worse than a bad one. At least with a bad HYP you know what went wrong. |
| **NEVER restart adbd while connected over RNDIS** | Can permanently lose the ADB connection until reboot. |
| **ALWAYS back up before flashing** | Use `dump_all.sh` or `edl rl`. Takes 2 minutes. Can save you hours. |

---

## 10. Files In This Toolkit

```
lululemon-mirror-toolkit/
├── README.md                          — This file
├── partition_map.txt                  — Full partition table with sector offsets
├── checksums_reference.md5            — MD5 checksums of stock Gen 1 partitions
├── payloads/
│   ├── stage1.bin                     — CVE-2026-25262 PBL auth bypass payload (93 KB)
│   └── stage2.bin                     — Firehose programmer payload (93 KB)
├── firmware/
│   ├── hyp_oem.img                    — OEM Hypervisor image (512 KB)
│   ├── hyp.bin                        — Stock HYP partition dump (512 KB)
│   ├── sbl1.bin                       — Stock SBL1 partition dump (512 KB)
│   ├── sbl1_noauth_tz.mbn            — SBL1 with auth bypass for warm boot (512 KB)
│   ├── sbl1_original.mbn             — Original SBL1 reference copy (512 KB)
│   ├── tz.bin                         — Stock TrustZone partition dump (512 KB)
│   ├── rpm.bin                        — Stock RPM partition dump (512 KB)
│   ├── aboot.bin                      — Stock ABOOT partition dump (1 MB)
│   ├── abootbak.bin                   — Stock ABOOT backup partition dump (1 MB)
│   ├── boot.bin                       — Stock boot partition dump (32 MB)
│   ├── boot-key-v2.bin               — Modified boot image with ADB key (32 MB)
│   ├── boot-stock-adb-v2.img         — Stock boot with ADB enabled (32 MB)
│   ├── devinfo.bin                    — Stock devinfo partition dump (1 MB)
│   ├── devinfo_unlocked.bin          — Patched devinfo with unlock byte set (1 MB)
│   └── misc.bin                       — Stock misc partition dump (1 MB)
├── configs/
│   └── mirror_defconfig               — Full kernel .config (3984 lines)
├── logs/                              — Runtime logs (gitignored)
├── output/                            — Script output data (gitignored)
└── scripts/
    ├── dump_all.sh                    — Back up all 29 partitions in one command
    ├── flash_hyp.sh                   — Recover from bad HYP flash (with backup + verify)
    ├── unlock_edl.sh                  — Unlock bootloader via EDL devinfo patch
    ├── exploit/
    │   ├── warm_boot_v2.py            — Main CVE-2026-25262 exploit (PBL warm boot)
    │   ├── warm_boot_v2_patched.py    — Patched variant of warm boot exploit
    │   └── warm_boot_pbl.py           — PBL-level exploit with SBL1 override
    ├── diagnostics/
    │   ├── pbl_recon.py               — PBL reconnaissance and memory dump
    │   ├── full_partition_audit.py    — Verify all partitions against golden dump
    │   └── read_gpt.py                — Read and display GPT partition table
    ├── flash/
    │   ├── flash_hyp_exploit.py       — Flash HYP via firehose (exploit path)
    │   ├── flash_devinfo.py           — Flash devinfo via firehose
    │   ├── flash_devinfo_unlock.py    — Flash unlocked devinfo via firehose
    │   ├── flash_root_v2.py           — Flash rooted system via firehose
    │   └── flash_system_root.py       — Flash system + boot + devinfo via firehose
    └── recovery/
        ├── auto_restore.py            — Automated partition restore
        └── golden_restore_robust.py   — Robust golden dump restore with verification

## Files you must dump yourself

The following files are too large for git and must be dumped from your own mirror:

- `firmware/system.bin` (~1.2 GB) — Full system partition dump
- `firmware/system-rooted.bin` — Rooted system image (if building from stock)
- `firmware/modem.bin` (64 MB) — Modem firmware
- `firmware/recovery.bin` (32 MB) — Recovery partition

Use `scripts/dump_all.sh` to back up everything from your mirror before modifying it.
```

---

## Credits

- Firmware analysis and tools by the FRIDAY agent fleet
- OEM HYP dumped from stock Gen 1 RevP18 mirror, December 2026
- Boot chain reverse engineering: 12 parallel analysis agents on full eMMC dump
- LineageOS device tree: 20 parallel build agents

## License

This toolkit is provided for educational and recovery purposes. The firmware images are property of Curiouser Products Inc. / Lululemon. Use at your own risk.
