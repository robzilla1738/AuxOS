# Security Policy

AuxOS builds security guarantees incrementally: every claim is tied to an explicit trusted computing base (TCB), a verifiable revision, and reproducible evidence (see [planning/AuxOS-Roadmap.md](planning/AuxOS-Roadmap.md), sections 10 and 19).

## Reporting a Vulnerability

**Do not open a public issue, pull request, or discussion for suspected security vulnerabilities.**

Use the private security reporting path:

- **Preferred**: GitHub Private Vulnerability Reporting (Security Advisories) on the repository once hosted, or direct encrypted/private contact with the repository maintainer (`robzilla1738`).
- **Include**:
  - Affected component and exact git revision or release artifact SHA-256.
  - Violated security claim (memory isolation, capability attenuation/revocation, approval integrity, update/supply-chain integrity, or data-domain isolation).
  - Minimal reproduction steps, trace, or counterexample fixture.
  - Any assumptions about hardware, firmware, or attacker privilege.

### Response Process

1. Acknowledge receipt privately and assign an investigator independent of the affected code path where practical.
2. Reproduce on a clean revision and capture a deterministic regression test or model counterexample.
3. Develop and verify a fix without expanding unrelated authority, then coordinate disclosure and release notes alongside the updated evidence bundle.

## Scope of Security Claims ("Trust Follows the Claim")

AuxOS separates its trust lists by claim and publishes both per release build:

- **Memory isolation TCB**: UEFI loader, microkernel (`boot/`, `kernel/`), hardware CPU/MMU, and DMA/IOMMU configuration.
- **Approval integrity TCB**: Input routing path, protected prompt renderer, policy evaluator, and effect executor.

Explicit non-claims and assumptions (hardware microarchitectural side channels, physical tampering, compromised firmware below measured boot, or unverified third-party peripherals) must be stated per release rather than implied away.

## Supply Chain and Key Handling

- **Offline pinned builds**: Source revisions, compiler commits, firmware digests, and lockfiles are pinned in `build/pins.lock.json` and verified prior to compilation.
- **Independent reproducible checks**: Unsigned release payloads are built cleanly in independent environments and compared byte for byte before signing.
- **Strict key separation**: Routine development, CI, and verification suites use dedicated test fixtures and throwaway test keys only. Real signing keys, offline root trust, and external publication stay strictly outside automated implementation workflows.

## Release-Blocking Conditions

The following defects block any release regardless of other test results:

- Any unexplained authority increase or post-revocation admission.
- Loss of acknowledged user data or torn storage roots.
- Any bypass, occlusion, or synthetic confirmation of a protected approval surface.
- A recovery image unable to unlock a supported backup, or a disk restore that silently revives revoked grants.
- Unowned temporary security exceptions or mocks linked into release artifacts.
