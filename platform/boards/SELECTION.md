# ADR-BOARD-001: Reference x86-64 Workstation & Alternate Board Selection

- **Task**: `BOARD` (Release 0)
- **Status**: Accepted (Pre-Physical-Probe; all physical devices are `candidate` until `METAL` executes on real hardware)
- **Roadmap Authority**: `AuxOS-Roadmap.md` sections 04, 09, 11, 12, 13, 14, 18, 19, and Appendix (`BOARD`, `METAL`, `DMA`, `IO`, `GPU`, `NPROBE`, `NPU`, `FLEET`)

## 1. Problem

AuxOS needs one fixed physical x86-64 UEFI reference workstation for Release 0 (`METAL`) through Release 3 (`G3`) and one viable, vendor-independent alternate x86-64 board so bring-up is never trapped by broken IOMMU ACS granularity, inseparable display/compute GPU resets, or an unqualifiable NPU.

In addition, development runs on an Apple Silicon host until physical hardware is attached. The board specification must therefore keep an explicit, machine-checked boundary between:
1. **Emulated VM reference (`qemu-q35-reference`)** — deterministic CI and early kernel/Rune development only.
2. **Documented public specs (`documented_spec`) vs. unmeasured board facts (`pending_physical_probe`)** — exact PCI subsystem IDs, silicon revisions, BIOS build hashes, and IOMMU group layouts must never be fabricated before physical capture.
3. **Device lifecycle states**: `candidate` → `detected` → `functional` → `qualified` (or `unsupported`).

## 2. Ranking Rubric (Roadmap Section 19)

Every candidate workstation was scored from 1 (poor/blocking) to 5 (strong) across the ten criteria required by Roadmap sections 09, 11–14, 18, and 19:

| Criterion | Weight | What Earns a 5 |
| --- | :---: | --- |
| **1. Open Documentation** | 15% | Public CPU/IOMMU manuals, open GPU ISA/PRMs & upstream Linux drivers, open wired NIC docs, upstream NPU driver |
| **2. Firmware / UEFI Quality** | 10% | Standard UEFI 2.x, user-owned Secure Boot keys, clean ACPI (`DMAR`/`IVRS`/`MCFG`/`FADT`/`SPCR`), LVFS capsules, disableable RAID/VMD |
| **3. Serial / Debug Access** | 15% | Physical 16550 RS-232 COM port and/or out-of-band hardware SOL + remote power control for `METAL` and `RECOVER` |
| **4. IOMMU Isolation (VT-d / AMD-Vi + ACS)** | 15% | DMA + interrupt remapping, clean PCIe ACS group isolation, documented errata, no locked non-isolated bridges |
| **5. Display Scanout** | 10% | Clean UEFI GOP + documented DRM/display engine supporting 2560×1440 @ 120 Hz (R3 Interaction scorecard) |
| **6. Storage (NVMe)** | 5% | Standard PCIe 4.0 M.2 NVMe without mandatory proprietary RAID/VMD layer |
| **7. Wired NIC** | 10% | Openly documented PCIe GbE/2.5GbE controller (public datasheet + upstream driver + MSI-X + FLR) |
| **8. Power / ACPI & FLR Reset** | 5% | Clean ACPI S5/reset, PCIe FLR on peripherals, usable energy/thermal telemetry |
| **9. GPU Compute & Reset Isolation** | 10% | Open driver stack, `drm-usage-stats` accounting, engine reset, AND physical PCIe slot escape hatch to separate display from compute |
| **10. NPU Candidate Support** | 5% | Integrated NPU with upstream Linux accelerator driver (`ivpu` / `amdxdna`) and IOMMU backing |

### Candidate Scoring Matrix

| Criterion (Weight) | **Lenovo ThinkStation P3 Tiny Gen 2** (Primary) | **Framework Desktop Mini-ITX Strix Halo** (Alternate) | ASUS NUC 14 Pro vPro (Rejected) | ASRock Ind. NUC BOX-255H (Rejected) | Apple Mac Studio M-Series (Rejected) |
| --- | :---: | :---: | :---: | :---: | :---: |
| 1. Open Docs (15%) | **4** (Intel SDM, VT-d, PRM, `xe`, `ivpu`, I219) | **4** (AMD APM, AMD-Vi, RDNA ISA, `amdgpu`, `amdxdna`, open EC; closed RTL8126 docs) | 4 | 4 | 1 |
| 2. Firmware/UEFI (10%) | **4** (Enterprise UEFI, LVFS, custom SB keys; proprietary FSP/CSME) | **4** (UEFI, custom SB keys, open Zephyr EC; proprietary AGESA/PSP) | 4 | 3 | 1 |
| 3. Serial/Debug (15%) | **5** (Rear RS-232 punch-out COM + Intel AMT SOL + AMT power) | **3** (No stock DB9; needs PCIe 16550 UART card in Mini-ITX case/bench or EC UART) | 3 (AMT SOL only; no onboard RS-232 header) | 4 (Internal COM header; no PCIe slot) | 1 |
| 4. IOMMU/ACS (15%) | **4** (Intel VT-d + IR + Q870/CPU PCIe ACS; probe pending) | **4** (AMD-Vi + IR + SoC/PCIe x4 ACS; probe pending) | 4 | 4 | 1 |
| 5. Display (10%) | **4** (GOP + Xe-LPG DP 1.4/HDMI 2.1, 1440p@120Hz) | **4** (GOP + DCN 3.5 DP 2.1/HDMI 2.1, 1440p@120Hz) | 4 | 4 | 2 |
| 6. Storage (5%) | **5** (3× M.2 NVMe; VMD disableable) | **5** (2× M.2 PCIe 4.0 NVMe; direct SoC) | 5 | 5 | 2 |
| 7. Wired NIC (10%) | **5** (Intel I219-LM; public docs + `e1000e`) | **3** (Realtek RTL8126 5GbE; `r8169` only, no public datasheet) | 5 (Intel I226-LM) | 5 (Dual I226) | 2 |
| 8. Power/Reset (5%) | **4** (ACPI S5/reset, RAPL, AMT power cycle) | **4** (ACPI S5/reset, open Zephyr EC, S0ix) | 4 | 4 | 1 |
| 9. GPU/Reset (10%) | **4** (Xe-LPG `xe` + **PCIe 4.0 slot** escape hatch; modest 4-Xe iGPU) | **5** (RDNA 3.5 8060S 40 CU + **PCIe 4.0 x4 slot** + unified 64–128 GB RAM) | 3 (No internal PCIe slot) | 3 (No internal PCIe slot) | 1 |
| 10. NPU (5%) | **3** (Intel AI Boost `ivpu`, 13 TOPS ceiling; signed fw) | **4** (AMD XDNA 2 `amdxdna`, 50 TOPS; signed fw + protocol coupling) | 3 (NPU 3720) | 4 (Arrow Lake-H NPU) | 1 |
| **Weighted Score (/5.00)** | **4.30** | **3.95** | **3.90** | **4.05\*** | **1.20** |

*\*Note on ASRock Industrial NUC BOX-255H (4.05) vs. Framework Desktop (3.95):* Framework Desktop is chosen as the **Alternate** over ASRock NUC BOX-255H because the alternate board MUST provide **silicon-vendor, IOMMU, GPU, and NPU diversity** against the Intel primary workstation AND provide an internal PCIe slot for display/compute separation. An Intel-on-Intel alternate would share VT-d, Xe-LPG, and `ivpu` failure modes with the primary board.

## 3. Selected Primary Reference Workstation

**Lenovo ThinkStation P3 Tiny Gen 2** (`primary-x86_64`)
- **Required SKU Profile**: Intel Core Ultra 7 265 (Arrow Lake-S, vPro Enterprise), Intel Q870 chipset, integrated Intel Xe-LPG graphics (**explicitly ordered WITHOUT a discrete NVIDIA RTX GPU**), rear punch-out physical RS-232 COM port option, 32–64 GB DDR5 SO-DIMM/CSODIMM, M.2 2280 PCIe 4.0 NVMe SSD, Intel I219-LM 1GbE.
- **Why Primary**:
  1. **Zero-compromise `METAL` serial & recovery path**: Offers BOTH a physical RS-232 16550 COM port (independent of USB and Ethernet stacks during early kernel bring-up) AND Intel AMT Serial-over-LAN + out-of-band power control for deterministic automated `RECOVER` power-cut testing.
  2. **Cleanest Release 1 (`IO`) driver surface**: Intel SDM, Intel VT-d specification, Intel Xe PRMs, Intel I219-LM documentation, standard PCIe NVMe (with VMD disabled), and standard xHCI minimize reverse-engineering risk during Release 0–1.
  3. **Built-in Section 19 graphics-reset escape hatch**: Unlike 4×4 mini-PCs (ASUS NUC 14 Pro, ASRock NUC BOX-255H), the ThinkStation P3 Tiny Gen 2 includes an **internal low-profile PCIe 4.0 expansion slot**. If integrated Xe-LPG compute resets disrupt display scanout, AuxOS can keep display scanout on the iGPU and isolate compute onto a discrete open-driver PCIe GPU (or vice versa) without abandoning the workstation.
  4. **Release 3 (`RADIO`/`MEDIA`/`DESK`) readiness notes**: Includes Intel Wi-Fi 7 BE200 / Bluetooth 5.4 (upstream `iwlwifi`/`btintel`, signed firmware blobs) and standard HDA audio combo jack, giving a clear hardware path for R3 `RADIO`/`MEDIA` without blocking R0–R1 bring-up.
- **Known Risks & Documented Gaps**:
  - Proprietary UEFI/FSP/CSME, Intel GuC/HuC/DMC, and Intel NPU signed firmware blobs.
  - Arrow Lake-S integrated Xe-LPG (4 Xe-cores) and Intel AI Boost NPU (13 TOPS) have lower peak inference throughput than Strix Halo; may hit Release 2/3 Compute/Placement ceilings.
  - Exact PCI subsystem IDs, I219-LM/xHCI/NPU Q870 device IDs, BIOS build hash, ACPI `SPCR`/`DMAR`/`FADT` layouts, and OEM NVMe identity are all `pending_physical_probe`.

## 4. Selected Viable Alternate Board

**Framework Desktop Mainboard (Mini-ITX, AMD Ryzen AI Max+ 395 / Strix Halo)** (`alternate-x86_64`)
- **Required Deployment Profile**: Mini-ITX mainboard with 64–128 GB unified LPDDR5X, dual M.2 2280 PCIe 4.0 NVMe, Realtek RTL8126 5GbE, mounted in a standard Mini-ITX test bench or enclosure exposing the open-ended PCIe 4.0 x4 (25W) slot for a standard PCIe 16550 UART card during `METAL` (or a discrete display/compute split card).
- **Why Viable Alternate**:
  1. **True fault-domain independence from Primary**: Distinct CPU vendor (AMD Zen 5 vs. Intel Arrow Lake-S), distinct IOMMU (AMD-Vi `IVRS` vs. Intel VT-d `DMAR`), distinct GPU architecture/driver (AMD RDNA 3.5 `gfx1151` / MIT-licensed `amdgpu` vs. Intel Xe-LPG / `xe`), and distinct NPU architecture/driver (AMD XDNA 2 50 TOPS / `amdxdna` vs. Intel AI Boost 13 TOPS / `ivpu`).
  2. **Stronger Release 2/3 Local AI Headroom**: Unified 256-bit LPDDR5X (64–128 GB), 40-CU RDNA 3.5 GPU, and 50-TOPS XDNA 2 NPU provide a direct upgrade path if Primary's 4-Xe-core iGPU or 13-TOPS NPU fails Release 2/3 compute or energy-per-task targets.
  3. **Open Embedded Controller & Repairability**: Open-source Zephyr EC firmware and standard Mini-ITX form factor with an open-ended PCIe 4.0 x4 slot.
  4. **Release 3 (`RADIO`/`MEDIA`) readiness notes**: Includes M.2 AMD RZ717 Wi-Fi 7 / Bluetooth module and standard audio header.
- **Why Alternate (Not Primary)**:
  - Stock chassis lacks a rear DB9 RS-232 COM port and Intel AMT SOL; requires a Mini-ITX test bench/case with a PCIe 16550 UART card (or FCH UART/DbC bring-up) for `METAL`.
  - Realtek RTL8126 5GbE lacks a public register-level programmer manual (relying on Linux `r8169`), increasing Release 1 `IO` wired NIC risk relative to Intel I219-LM.
  - Newer Strix Halo silicon has tighter firmware-to-driver coupling (`amdxdna` `aie2_check_protocol`, `gfx1151` queue-reset maturity).

## 5. Rejected Alternatives

1. **ASUS NUC 14 Pro (`NUC14RVH` vPro, Intel Core Ultra 7 165H)**: Strong wired NIC (Intel I226-LM 2.5GbE) and AMT SOL, but its Technical Product Specification confirms no onboard legacy RS-232 COM header and no internal PCIe expansion slot—eliminating both raw physical COM1 bring-up and the Section 19 discrete display/compute separation fallback.
2. **ASRock Industrial NUC BOX-255H (Intel Core Ultra 7 255H)**: Excellent internal RS-232/422/485 header and dual Intel I226 NICs, but lacks an internal PCIe slot for display/compute separation, has narrower enterprise firmware/LVFS availability than ThinkStation, and duplicates the Intel vendor stack if paired with an Intel primary.
3. **Apple Silicon Workstations (Mac Studio / Mac mini, AArch64)**: Violates Release 0 x86-64 + UEFI architecture (Roadmap section 04); undocumented proprietary GPU/ANE/DART interfaces. AArch64 portability is explicitly scheduled for Release 4 (`FLEET`) and Release 5 (`MOVE`).
4. **Workstations with Discrete NVIDIA RTX GPUs as Primary Graphics**: Closed GSP firmware and undocumented display/compute command queues violate Section 19's open-documentation and reviewable-reset criteria. The Lenovo P3 Tiny Gen 2 reference SKU therefore explicitly excludes discrete NVIDIA cards.
5. **Coreboot Router/Firewall Appliances (e.g., Protectli Vault)**: Open firmware is desirable, but these boards lack qualified GPU compute engines, 120 Hz workstation display pipelines, and NPU candidates required by Releases 2–3.

## 6. Invariants (Machine-Enforced by `validate.py`)

1. **No fabricated hardware state**: No device may be marked `detected`, `functional`, or `qualified` without `identity.identity_status == "measured_hardware"`, strictly formatted measured IDs (PCI `0xXXXX`/`0xXX`/`0xXXXX:0xXXXX`, or documented ACPI/ISA formats for Intel VT-d `ACPI:DMAR`, non-PCI serial `PNPxxxx`/`ACPI:SPCR`, and `ACPI:FADT`), a non-empty `evidence_ref` inside the dedicated `platform/boards/evidence/` directory (never a source file), and a matching lowercase 64-char `evidence_sha256` digest.
2. **Physical unsupported claims require diagnostic evidence**: Marking a device `unsupported` on a `physical_workstation` requires a verified diagnostic `evidence_ref` + `evidence_sha256` inside the dedicated evidence root (matching `NPROBE` acceptance criteria). Only `emulated_vm` boards may mark absent accelerators `unsupported` without physical evidence.
3. **Emulation never qualifies hardware**: An `emulated_vm` board (`qemu-q35-reference`, pinned to `boot/qemu/machine.json` and `build/pins.lock.json`) can never hold `qualification_status == "qualified_physical"` and none of its devices may ever be marked `qualified`.
4. **Complete peripheral coverage**: Every registered board must explicitly record all nine core subsystems (`dma_iommu`, `display`, `storage`, `input_usb`, `network_wired`, `power_reset`, `gpu`, `npu`, `serial_debug`) plus explicit `documentation_gaps`.
5. **Vendor-diverse fallback preserved**: `registry.json` must maintain a physical `primary` board and at least one physical `alternate` board from a distinct CPU/silicon vendor.

## 7. Verification Method

- **Static & Honesty Verification (Release 0 `BOARD`)**: Run `python3 platform/boards/validate.py`, `python3 platform/boards/validate.py --report markdown`, and `python3 -m unittest -v` in `platform/boards/`.
- **Physical Verification (Release 0 `METAL` → Release 3 `NPU`/`DESK`)**: Capture real serial output, UEFI memory map, BIOS version/hash, `DMAR`/`IVRS` tables, PCI BDF/vendor/device/subsystem/revision dumps, IOMMU groups, reset/FLR fault tests, and accounting error bounds as immutable evidence artifacts before promoting any device out of `candidate`.

## 8. Migration & Fallback Triggers (Roadmap Section 19)

Promote `alternate-x86_64` (Framework Desktop Strix Halo) to primary—or install a discrete open-driver PCIe GPU into `primary-x86_64`—if ANY of the following occurs on physical hardware:

1. **Serial/Boot Blocker (`METAL`)**: Primary board firmware fails to expose usable physical RS-232 or AMT SOL serial output or provides an irreconcilable UEFI memory map.
2. **IOMMU Isolation Failure (`DMA`)**: VT-d `DMAR` or PCIe ACS fails to isolate NVMe, NIC, xHCI, GPU, or NPU into non-aliased DMA domains, leaving private data paths unsafe.
3. **Graphics Queue Reset Failure (`GPU` / `RENDER`)**: A compute hang or engine reset on the integrated GPU disrupts the compositor scanout or protected approval surface. Mitigation order per Section 19: (a) keep GPU exclusive, (b) separate display scanout and compute onto independent PCIe engines via the PCIe 4.0 slot, or (c) migrate to `alternate-x86_64`.
4. **NPU Unqualifiable or Throughput-Blocked (`NPROBE` / `NPU` / `PLACE`)**: Primary NPU lacks functional firmware loading, memory clearing, reset recovery, or cannot meet Release 3 `PLACE` compute/energy targets; migrate to `alternate-x86_64` (XDNA 2) or keep the Release 3 NPU requirement visibly open in the matrix.
