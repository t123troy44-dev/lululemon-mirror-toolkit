# CVE-2026-25262 Exploit Payloads

Pre-built PBL exploit payloads for Qualcomm MSM8916 / APQ8016E (HWID 007060E1).

## Files

- `stage1.bin` — Initial PBL hash auth bypass payload (93 KB)
- `stage2.bin` — Sahara-to-firehose transition payload (93 KB)

## What these do

**stage1.bin**: Exploits CVE-2026-25262 (hash authentication bypass in PBL Sahara
mode) to gain code execution inside the PBL context. Patches the hash check
routine so that any firehose programmer is accepted regardless of OEM signing.

**stage2.bin**: Loads a custom firehose programmer that gives full raw eMMC read/write
access via the standard Qualcomm firehose XML protocol. This is functionally
equivalent to having an OEM-signed firehose programmer (which Lululemon/Curiouser
never released).

## Usage

These payloads are used automatically by the exploit scripts in `scripts/exploit/`.
You should not need to run them manually.

```bash
# The warm boot exploit loads both payloads automatically
cd scripts/exploit
sudo python3 warm_boot_v2.py
```

## Target hardware

These payloads are built specifically for HWID `007060E1` (MSM8916/APQ8016E).
They will NOT work on other Qualcomm SoCs.
