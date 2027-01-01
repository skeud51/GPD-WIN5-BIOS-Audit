# GPD WIN 5 — BIOS 2.25 vs 2.29

Independent comparative firmware audit performed using **OpenAI Codex (GPT-6.3 Astra Ultra)**.

## Key findings

| Component | BIOS 2.25 | BIOS 2.29 |
|---|---|---|
| AMD AGESA | 1.0.0.2a | 1.0.0.2e |
| CPU microcode | 0B700037 | 0B70003E |
| SMU firmware | 10.100.7.0 | 10.100.16.0 |
| Default maximum memory speed | Auto | 7500 MT/s |
| Memory profile entries | 21 | 23 |
| EC firmware date | November 2025 | November 2026 |

## Additional findings

- 279 of 448 distinct UEFI files modified.
- 4 of 81 identified ACPI tables modified.
- Two additional memory chip references.
- Updated AMD PSP firmware.
- Eight identified USB-C controller firmware blocks unchanged.
- Updated AMI flashing utility.

## Hardware verification

Windows Task Manager confirms 7500 MT/s on my 64 GB GPD WIN 5 running BIOS 2.29.

The 8000 MT/s option remains present in the firmware.

## Potential benefits

- Improved memory compatibility.
- AMD security mitigations.
- Potential improvements in stability during simultaneous GPU and NPU workloads.

## Limitations

General GPU stability, WinRE improvements, battery life, fan behavior and USB reliability have not been conclusively verified.

GPD states that downgrading to previous BIOS versions is no longer supported.

## Documentation and evidence

This repository contains:

- Detailed French-language technical report.
- 34-file evidence package.
- Binary comparison results.
- SHA-256 integrity records.
- Analysis and verification scripts.

## References

- Official GPD firmware: https://www.gpd.hk/gpdwin5firmwaredriver
- AMD security bulletin: https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7072.html
- AMD GPU/NPU stability investigation: https://github.com/ROCm/TheRock/issues/8709

## Transparency

This investigation was commissioned by a GPD WIN 5 owner and performed using OpenAI Codex.

No firmware flashing utilities were executed during the audit. Original firmware archives remained unchanged.

This is an independent community investigation, not an official GPD changelog. Independent verification and community feedback are welcome.
