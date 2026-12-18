# VM Preview Virtio-Net Bring-up

The VM preview kernel probes a polled legacy virtio-pci network device during
boot, after `block::init()` and `rng::init()` and before `AUXOS_BOOT_READY`:

- Present: `AUXOS_VM_NET status=present mac=xx:xx:xx:xx:xx:xx link=up|down`
- Absent: `AUXOS_VM_NET status=absent reason=<reason>` (boot continues)

The driver in `boot/kernel/src/net.rs` is compiled with the `vm-preview` feature and
supports legacy I/O BAR devices `1af4:1000` and transitional `1af4:1041` with a legacy
I/O BAR. It disables MSI-X via a bounded capability scan, resets/fault-latches the
device with bounded polling, negotiates only `VIRTIO_NET_F_MAC` and
`VIRTIO_NET_F_STATUS`, and provides kernel-internal polled `send_frame`/`recv_frame`
helpers. No network stack or socket syscall is wired: only `SYS_NET_INFO` status/MAC is
exposed to Ring 3, raw frame helpers are not exposed, and `vm_net_policy` is an
offline/deny-by-default library model not connected to the driver or desktop UI
(`Net off` / `denied (offline)`).

## Syscall

`SYS_NET_INFO = 16` requires a live use grant for `CapKind::Net` (object id 6,
granted to `VM_PREVIEW_KIND`; preview capability handle count is 7).

The success return value is a packed `u64` (never a negative error code):

| Bits | Meaning |
| --- | --- |
| `0..8` | Flags: bit 0 = device present, bit 1 = link up |
| `8..56` | 6-byte MAC, byte `i` at bits `8 + 8*i` |

An absent or faulted device returns `0`. A missing capability returns
`-1` (`NotPermitted`).

`runtime/auxos/std-shim/src/auxos_sys.rs` exposes:

```rust
pub fn net_info() -> Result<(bool, bool, [u8; 6]), i64>;
// (present, link_up, mac)
```

## QEMU device options

Raw preview image boots work with explicit PCI addresses that keep OVMF
discovery stable alongside virtio-blk:

```text
-netdev user,id=n0
-device virtio-net-pci,netdev=n0,addr=0x3
-device virtio-rng-pci,addr=0x4
-drive if=none,id=vmdisk,format=raw,file=<raw image>
-device virtio-blk-pci,drive=vmdisk,bootindex=1
```

For the offline default boot, replace the netdev/net device with `-net none`.

## Drill

```text
python3 -B verify/vm_preview/net_drill.py \
  --image <raw image> \
  --out-dir <out dir> \
  --report <report.json>
```

`net_drill.py` copies the raw image and OVMF vars per case, boots a `with_net`
case (expects `status=present`, `link=up`, non-zero unicast MAC, and
`AUXOS_BOOT_READY status=ok`) and a `without_net` case (expects
`status=absent` and `AUXOS_BOOT_READY status=ok`), terminates QEMU on timeout,
and writes a JSON report. Pass `--kvm` to enable KVM acceleration.

Verified on this host with the QEMU arguments above:

- `with_net`: `AUXOS_VM_NET status=present mac=52:54:00:12:34:56 link=up`,
  `AUXOS_VM_CAPS status=pass handles=7 selftest=ok`, desktop ready.
- `without_net`: `AUXOS_VM_NET status=absent reason=virtio_net_not_found`,
  `AUXOS_BOOT_READY status=ok`, desktop ready.

`net_drill.py` is also run by `python3 -B build/verify.py vm-preview --modes both
--extended` (Python 3.15 host, QEMU 11.1.4, pinned EDK2 firmware digests in
`build/pins.lock.json`); reports live under `target/verify-out/VM_PREVIEW/`. This is
VM emulation evidence only — no physical NIC, IOMMU/DMA isolation, or hardware network
qualification is claimed, and no live TCP/IP or policy enforcement is implemented.
