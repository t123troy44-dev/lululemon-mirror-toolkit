# Lululemon Mirror Gen 1 - Complete Recovery & Root Guide

## December 2026 Update - Full Working Recovery

This guide documents the **complete, proven process** to recover a bricked Lululemon Studio Mirror Gen 1, get persistent root ADB, and run custom software on the 40-inch display.

**What you get at the end:**
- Persistent custom Android 6.0.1 that boots every time with display ON
- Root ADB over WiFi (192.168.0.x:5555)
- Screen stays on permanently
- Touch injection over network
- Ready for custom apps (smart mirror, home assistant, FRIDAY AI avatar, etc.)

---

## Hardware Specs

| Component | Detail |
|-----------|--------|
| SoC | Qualcomm APQ8016E (Snapdragon 410, ARM Cortex-A53 quad-core) |
| Board | Custom Lululemon MIR63A0-00-P1 (based on Inforce IFC-6309) |
| Display | Samsung LM40SAMFHD700AG25WV, 40", 1920x1080, dual-channel LVDS |
| Display Bridge | Toshiba TC358775 DSI-to-LVDS |
| eMMC | ~7.1GB total (system 1.2GB, userdata 5.2GB) |
| RAM | 1GB |
| WiFi | Qualcomm Pronto WCN36xx |
| Touch | IR camera-based (NOT capacitive) via iCE40 FPGA |
| FCC ID | 2AOSD-RLSYM1R0 |

---

## What You Need

1. **A working Gen 1 mirror** (to dump golden firmware from) OR the golden dump files
2. **Linux computer** (tested on Ubuntu 22.04, we used a server called friday6)
3. **USB-A cable** to the mirror's top USB port
4. **D+ short adapter** - USB Type A screw terminal, bridge D+ (pin 3) to GND (pin 4)
5. **Python 3** with pyusb/libusb
6. **CP2102 UART adapter** (optional, for debugging - 115200 baud, 1.8V logic)

---

## Critical Technical Findings

### ABOOT checks SHA1 hash only, NOT cryptographic signatures
The LK bootloader (ABOOT) verifies the boot image by checking the SHA1 hash stored in the boot image header. It does NOT check a cryptographic signature against an OEM key. This means you can modify the boot ramdisk freely as long as you recompute the SHA1 hash correctly.

**Key detail:** `abootimg --create` zeros out the SHA1 hash field, causing ABOOT to reject the image. You must compute the correct SHA1 and binary-patch it into the header.

### ANY property change to USB config crashes the kernel
Changing `ro.adb.secure=0`, `ro.debuggable=1`, or `ro.secure=0` in the boot ramdisk switches the USB from Qualcomm MTP mode (05c6:9039) to Google ADB mode (18d1:4ee2). The stock Android 6 USB driver crashes within 8-17 seconds of this mode switch. **Do NOT change any properties.**

### The working ADB method: pre-install keys in ramdisk
Instead of changing properties, add your ADB public key as `/adb_keys` in the boot ramdisk. Android reads this file for pre-authorized keys. The boot is 100% stock-identical in behavior - same USB mode, same everything - but ADB is pre-authorized.

### Module approach is dead
The adsprpc.ko kernel module hijack (replacing the real Qualcomm ADSP RPC module with a script that enables ADB) does not work:
- `pkill -9 adbd` variant: causes kernel oops before ADB authorization completes
- `stop adbd; start adbd` variant: adbd doesn't re-read keys, stays unauthorized
- No module variant achieves authorized ADB

### Display requires stock kernel
The TC358775 DSI-to-LVDS bridge driver is built into the stock kernel. The stock LK bootloader initializes the display when devinfo is locked. Using the golden dump's stock boot kernel (with only ramdisk modifications) keeps the display working.

### Hardware watchdog
Lululemon services pet a hardware watchdog. If you strip them from the system partition, the device crashes after ~25 seconds. Keep ALL Lululemon apps on the system partition - just disable the launcher via `pm disable`.

---

## Step-by-Step Recovery Process

### Step 1: Get a Golden Dump

If you have a second working mirror, dump its entire eMMC:

```bash
# Enter EDL on the working mirror (D+ short method)
# 1. Unplug mirror power
# 2. Short D+ (pin 3) to GND (pin 4) on the USB cable
# 3. Plug in power
# 4. Wait 2-3 seconds, release the short
# 5. Plug USB into your Linux computer
# Mirror appears as 05c6:9008

# Use the CVE-2026-25262 exploit to load firehose
python3 warm_boot_v2.py

# Dump all partitions
python3 dump_all.py
```

This gives you all 29 partitions including boot, system, devinfo, and userdata.

### Step 2: Prepare Modified Boot Image

```bash
# Extract the golden boot image ramdisk
cd /tmp/boot-mod
cp /path/to/golden-dump/boot.img .
abootimg -x boot.img

# Unpack ramdisk
mkdir ramdisk && cd ramdisk
gunzip -c ../initrd.img | cpio -id

# Add your ADB public key (from ~/.android/adbkey.pub on your Linux machine)
cp ~/.android/adbkey.pub adb_keys

# DO NOT change default.prop - leave all properties stock!

# Repack ramdisk
find . | cpio -o -H newc | gzip > ../new_ramdisk.cpio.gz
cd ..

# Repack boot image (preserves kernel + DTBs + cmdline)
cp boot.img boot-key.img
abootimg -u boot-key.img -r new_ramdisk.cpio.gz

# Recompute SHA1 hash (critical - ABOOT rejects wrong hash)
python3 fix_boot_sha1.py boot-key.img
```

### Step 3: Flash via CVE Exploit

```bash
# On the bricked mirror: D+ short to enter EDL
# Then run the exploit + flash script
python3 warm_boot_v2.py   # CVE-2026-25262 PBL exploit
python3 flash_all.py       # Flashes devinfo + boot-key + golden system
```

The flash script writes:
- **devinfo**: golden (locked bootloader - display works with locked devinfo)
- **boot**: boot-key.img (stock kernel + ADB key in ramdisk)
- **system**: golden system (completely unmodified - all Lululemon apps intact)

### Step 4: Boot and Verify

```bash
# Power cycle the mirror (unplug power, wait 5 sec, plug back in)
# Display should come up with Lululemon setup screen

# Check ADB (mirror connects to WiFi automatically)
adb connect <mirror-ip>:5555
adb shell id
# Should show: uid=2000(shell)
```

### Step 5: Get Root ADB

The stock adbd binary checks `ro.debuggable` and refuses to run as root. We patch the binary:

```bash
# Pull adbd from the mirror
adb pull /sbin/adbd /tmp/adbd_stock

# Find the ro.debuggable check and NOP it
# (The exact offset depends on your build - use a disassembler)
# The check is a cmp + branch that exits when ro.debuggable=0

# Push patched adbd and create mirror_fixup.sh
adb push /tmp/adbd_patched /data/local/tmp/adbd_root
adb shell chmod 755 /data/local/tmp/adbd_root
```

The `mirror_fixup.sh` script (placed at `/data/local/tmp/mirror_fixup.sh`) runs on boot via init.qcom.post_boot.sh:
1. Bind-mounts patched adbd over /sbin/adbd
2. Kills adbd (init auto-restarts it)
3. New adbd runs as uid=0 (root)

### Step 6: Configure for Custom Use

```bash
# Disable Lululemon launcher (keep all other apps for watchdog!)
adb shell pm disable-user --user 0 com.mirror.launcher

# Screen stays on forever
adb shell settings put system screen_off_timeout 2147483647

# Set WiFi to auto-connect
# (configure via the Lululemon setup screen before disabling launcher)

# Set DHCP reservation on your router for the mirror's MAC
```

---

## CVE-2026-25262 - PBL Sahara Exploit

This is the key to recovering bricked mirrors with secure boot. The Primary Boot Loader (PBL) has a vulnerability in its Sahara protocol handler that allows overwriting the function table at address 0x08003014. By hooking hashAuth, hashCheck, and PFCheck, we bypass secure boot entirely and load an unsigned firehose programmer.

The exploit (`warm_boot_v2.py`) contains:
- **STAGE1**: Exploit payload that overwrites the function table
- **STAGE2**: 93KB unsigned firehose programmer for eMMC read/write

Without this exploit, bricked mirrors with secure boot are **unrecoverable** through software alone (would need eMMC ISP soldering).

---

## USB Troubleshooting

The xHCI controller on your Linux computer gets corrupted from repeated EDL cycling. Symptoms: error -71 on USB enumeration.

**Fix procedure:**
1. Unplug ALL USB cables from the computer
2. Full PCI reset: `echo 1 | sudo tee /sys/bus/pci/devices/0000:00:14.0/remove; sleep 5; echo 1 | sudo tee /sys/bus/pci/rescan`
3. Unplug mirror power for 30+ seconds (drain capacitors)
4. Plug power, D+ short, then plug USB
5. Mirror should appear as 05c6:9008 cleanly

**Port notes:** Not all USB ports work equally. Test each one. We found only specific front ports (port 1-10) worked reliably on our server.

---

## Community

- **Discord**: Lemon Glass
- **GitHub repos**: repairman29/lulu-mirror-software-only, Onemoremichael/mirror-mirror, olm3ca/mirror
- **This toolkit**: t123troy44-dev/lululemon-mirror-toolkit

Built by Troy Thompson and the FRIDAY AI agent fleet. December 2026.

---

## Files in This Toolkit

| File | Purpose |
|------|---------|
| `scripts/warm_boot_v2.py` | CVE-2026-25262 PBL exploit |
| `scripts/flash_all.py` | Flash devinfo + boot + system via firehose |
| `scripts/flash_devinfo.py` | Flash devinfo partition (bootloader unlock byte 0x0D) |
| `scripts/dump_all.py` | Dump all 29 partitions from a working mirror |
| `scripts/fix_boot_sha1.py` | Recompute SHA1 hash in boot image header |
| `scripts/mirror_fixup.sh` | Persistent root + boot fixes (runs on every boot) |
| `firmware/hyp_oem.img` | OEM hypervisor partition (for HYP recovery) |
| `configs/mirror_defconfig` | Kernel defconfig for the mirror |
| `partition_map.txt` | Complete 29-partition eMMC layout |
| `checksums_reference.md5` | MD5 checksums for golden dump verification |
