# Lululemon Mirror Gen 1 — Python Scripts

Recovery, exploit, flashing, and diagnostic scripts for the Lululemon Studio Mirror Gen 1 (APQ8016E / MSM8916).

> **⚠️ These scripts interact with low-level hardware via USB. Run as root on Linux. Requires `pyusb` (`pip3 install pyusb`) and [bkerler/edl](https://github.com/bkerler/edl).**

---

## exploit/

Scripts that exploit CVE-2026-25262 (PBL Sahara auth bypass on MSM8916) to gain unsigned code execution via EDL mode.

| Script | Description |
|--------|-------------|
| **`warm_boot_v2.py`** | **The main exploit script.** CVE-2026-25262 PBL Sahara exploit + firehose loader + peek/poke memory access. Exploits the PBL auth check at `0x08003014` to load unsigned firehose, then provides full peek/poke primitives over OCIMEM and PBL ROM. Two phases: RECON (dump + analyze PBL) and WARM-BOOT (remap PBL pages + inject shellcode). |
| `warm_boot_v2_patched.py` | Patched variant of warm_boot_v2.py with additional fixes for edge cases (stale USB handles, mode-2 re-enumerations). |
| `warm_boot_pbl.py` | Full warm-boot PBL recovery — Aleph Security warm-boot technique adapted for MSM8916. Copies PBL to IMEM, patches auth checks, remaps page tables, and reboots into patched PBL that loads unsigned SBL1. Supports `--recon`, `--boot`, and `--fuse-check` modes. |

### Usage (warm_boot_v2.py)

```bash
# Put mirror in EDL mode (D+ short → power on → remove short after 2-3s)
# Verify: lsusb | grep 9008

# Run the exploit (recon mode — safe, read-only)
sudo python3 -u warm_boot_v2.py

# Full warm-boot (writes to IMEM only — volatile, lost on power cycle)
sudo python3 -u warm_boot_pbl.py --boot
```

---

## flash/

Partition flashing scripts. Some use the CVE exploit to load firehose first; others assume firehose is already running.

| Script | Description |
|--------|-------------|
| **`flash_root_v2.py`** | Two-step flash: runs CVE exploit in subprocess to load firehose, then opens fresh USB connection to flash boot, devinfo, and system partitions. Handles USB re-enumeration after exploit. |
| **`flash_devinfo.py`** | Flashes `devinfo_unlocked.bin` via CVE exploit + firehose. Unlocks the bootloader by patching the devinfo partition. |
| `flash_devinfo_unlock.py` | Simpler devinfo unlock — flashes via EDL/firehose without the CVE exploit (for when firehose is already loaded). |
| `flash_hyp_exploit.py` | Flashes OEM HYP to recover from bad HYP flash. Two modes: `--path1` (SBL1-level EDL, no exploit needed) or default (PBL-level EDL via CVE exploit). Writes + verifies both `hyp` and `hypbak`. |
| `flash_system_root.py` | Flashes system image with root access via firehose. |

### Usage (flash_root_v2.py)

```bash
# Edit paths at top of script to point to your images:
#   SYSTEM_IMG, BOOT_IMG, DEVINFO_IMG

# Put mirror in EDL mode, then:
sudo python3 -u flash_root_v2.py
```

---

## diagnostics/

Read-only diagnostic and analysis scripts. Safe to run — they don't write to any partitions.

| Script | Description |
|--------|-------------|
| `check_sahara_mode.py` | Quick check: is the mirror in Sahara/EDL mode? Detects USB device `05c6:9008`. |
| `check_secureboot.py` | Reads the mirror's secure boot state via Sahara COMMAND mode. Reports whether auth fuses are blown. |
| `full_partition_audit.py` | Dumps and audits all 29 partitions — sizes, checksums, primary/backup consistency. |
| `pbl_recon.py` | PBL reconnaissance — probes PBL ROM layout, finds auth routines, MCR instructions, and page table locations. |
| `read_gpt.py` | Reads GPT partition table via firehose to find partition offsets (sector start/size). |

---

## recovery/

Automated recovery scripts for common brick scenarios.

| Script | Description |
|--------|-------------|
| `auto_restore.py` | Automated full restore — detects brick type and applies the correct fix (bad HYP, bad boot, corrupted system). |
| `golden_restore_robust.py` | Robust golden restore — handles stale PBL, Sahara mode-2, and USB re-enumerations. Restores all critical partitions from backup images. |

---

## Requirements

- **OS**: Linux (tested on Ubuntu 22.04/24.04)
- **Python**: 3.8+
- **Dependencies**:
  ```bash
  pip3 install pyusb edl
  ```
- **Permissions**: Root required (`sudo`) for USB device access
- **Hardware**: USB-A cable + D+ short capability (see main README for EDL mode entry)

## Important Notes

1. **Paths**: Some scripts have hardcoded paths at the top (e.g., `SYSTEM_IMG`, `BOOT_IMG`). Edit these to point to your local backup images before running.
2. **Back up first**: Always run `dump_all.sh` (in parent `scripts/` directory) before flashing anything.
3. **CVE-2026-25262**: The exploit targets the PBL Sahara protocol auth check on MSM8916. It patches the auth word at `0x08003014` in OCIMEM to bypass signature verification, allowing unsigned firehose payloads to load.
4. **Volatile writes**: The warm-boot scripts write to IMEM/OCIMEM only — these are volatile and lost on power cycle. No permanent damage possible from the exploit itself. Partition flashing (flash scripts) IS permanent.
