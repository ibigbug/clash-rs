# Debugging Windows TUN with QEMU

Build on the host, run privileged TUN code in a disposable Windows guest, and
collect results over a control channel. Keep routing, DNS changes and driver
installation inside the guest. This workflow was used to debug the official
Wintun 0.14.1 DLL on Windows 10 x64 (including x86/WOW64) and Windows 11 ARM64.

## Stack and scope

| Component | Role |
| --- | --- |
| Rust/MSVC, Windows SDK | Build ClashRS, DLL fixtures and packet probes for Windows x64, x86 or ARM64 |
| QEMU 10.2, qcow2 | System emulation and a reusable Windows baseline with per-case overlay disks |
| WHPX / TCG, EDK2 | WHPX for x64 guests on an x64 Windows host; TCG plus ARM64 UEFI for ARM64 guests on that host |
| QEMU Guest Agent (QGA) | Execute commands and transfer files through virtio-serial, without a network adapter |
| QEMU Machine Protocol (QMP) | VM status, screenshots, keyboard input and power control, independent of QGA |
| Python, pytest, pycdlib, Pillow, 7-Zip | Drive cases, create payload ISOs, inspect screenshots and extract result disks |

ClashRS uses `tun-rs` to access Wintun. The optional embedded backend being
developed in [tun-rs #243](https://github.com/tun-rs/tun-rs/pull/243) loads the
official DLL through [memory-module](https://github.com/Itsusinn/memory-module-rs).
Its Rust `Library`/`Symbol` API manages ownership; optional native module
registration makes Windows attribute callbacks to Wintun itself. PE parsing
uses `object`, and instruction decoding uses `iced-x86` or `yaxpeax-arm`.
ClashRS master currently uses an external `wintun.dll`; select and pin the
experimental dependency explicitly when investigating embedding. ARM32 is
outside this workflow.

## 1. Prepare a baseline once

Install Windows from official media in a qcow2 disk, complete setup, and create
a local QA administrator. On x64, install the matching virtio serial driver and
QGA service from virtio-win media. Verify `guest-info` advertises `guest-exec`,
`guest-exec-status` and the required `guest-file-*` commands, then confirm a
command runs with driver-installation privileges. Shut down cleanly before
freezing the baseline. Keep its backing chain intact and never boot it while
an overlay is using it.

Use a separate directory for each case. In the examples below, QEMU tools are
on `PATH`, and image paths are relative to that directory. Create fresh overlays
from powered-off baselines; resolve backing paths before moving into a run
directory:

```powershell
$base = (Resolve-Path ../windows-x64-base.qcow2).Path
qemu-img create -f qcow2 -F qcow2 -b $base x64-run.qcow2
```

Record the Windows build, guest architecture, QEMU version/arguments and
baseline identity. Use separate baselines for x64 and ARM64. Keep OS images,
local account credentials, generated configurations and dumps out of Git.

## 2. Boot without changing the host network

For an x64 guest, expose QGA and QMP on separate loopback ports:

```powershell
qemu-system-x86_64.exe -machine pc -accel whpx -smp 1 -m 3328 `
  -drive file=x64-run.qcow2,if=ide,format=qcow2 -nic none `
  -device virtio-serial-pci,id=vserial `
  -chardev socket,id=qga,host=127.0.0.1,port=4444,server=on,wait=off `
  -device virtserialport,bus=vserial.0,chardev=qga,name=org.qemu.guest_agent.0 `
  -qmp tcp:127.0.0.1:4445,server=on,wait=off -display none -monitor none
```

Allocate distinct ports per concurrent VM. Snapshot host `Get-NetRoute` and
`Get-DnsClientServerAddress` before and after a run. `-nic none` still allows
guest-local Wintun traffic and the virtio control channel; it provides no
Internet access. For a full ClashRS forwarding test, deliberately add QEMU user
networking with a controlled destination, keep controller forwarding bound to
`127.0.0.1`, and record that different topology. Perform TUN route/DNS setup only
inside the guest.

### QGA automation

Connect to port 4444, prefix a `guest-sync-delimited` request with byte `0xFF`,
and ignore stale replies until its unique token returns. Repeat synchronization
after a timeout/reconnect. Then wait for `guest-ping` and inspect `guest-info`.
Send newline-delimited JSON; typical execution is:

```json
{"execute":"guest-exec","arguments":{"path":"C:\\qa\\probe.exe","arg":["embedded"],"capture-output":true}}
```

Poll `guest-exec-status` with the returned `pid` until `exited` is true. Decode
`out-data`/`err-data` from base64, check `exitcode`/`signal`, and fail on timeout
or truncated output. Upload through `guest-file-open`/`guest-file-write` (base64
chunks, checking byte counts)/`guest-file-close`; download logs with the
corresponding read operations. Verify SHA-256 inside the guest before running.
QGA runs in its service context; desktop auto-login is unnecessary after setup.

### ARM64 without a working guest agent

On an x64 host, use `qemu-system-aarch64`, `-machine virt,gic-version=3,virtualization=on`,
`-accel tcg,thread=multi`, `-cpu max,pauth-impdef=on,sve=off,sme=off`, four CPUs
and 4 GiB RAM. Attach a fresh ARM64 qcow2 overlay through NVMe, a read-only
`edk2-aarch64-code.fd` pflash image, and a **per-run copy** of the baseline's
provisioned UEFI variable store (initially seeded from `edk2-arm-vars.fd`).
Preserve the baseline's installed boot entry.
Add `ramfb`, `qemu-xhci`, `usb-kbd` and `usb-tablet`; retain `-nic none` and a
loopback QMP endpoint. The tested guest was Windows 11 ARM64 build 26300.9457.

Read the QMP greeting and issue `qmp_capabilities`. Use `screendump` for a host
PPM screenshot, `query-status`/`query-blockstats` to distinguish slow boot from a
stall, and `human-monitor-command` with `sendkey` for console input. Firmware
serial output does not establish a usable Windows COM port. This setup used
QMP keyboard control to open an elevated command prompt and run a guest script.

Package EXEs, prebuilt architecture-matched fixture DLLs and that script in a
Joliet ISO with pycdlib. Attach it as read-only USB storage, and attach a separate
writable FAT raw image for results (`qemu-xhci` plus `usb-storage`). Create the
latter with `qemu-img convert -O raw fat:16:seed results.img`, where `seed/`
contains a marker file. In the guest, identify the result volume by its marker;
if it has no drive letter, discover its volume name and assign one with
`mountvol`. Copy payload files to writable `C:\qa` and clear copied fixture
read-only attributes before tests that call `BeginUpdateResourceW`.

Run each EXE with stdout/stderr redirected to a log, immediately save
`%errorlevel%` to a separate exit-status file, then copy both to the result
volume. Flush/dismount it with `mountvol <drive>: /p`, shut down Windows and wait
for QEMU to exit before extracting with `7z x results.img`. This avoids requiring
a guest NIC, network share or ARM64 QGA installation.

## 3. Build and transfer the exact candidate

Follow the [build prerequisites](https://docs.watfaq.com/clash/en/quick-start/#prerequisites). From the
ClashRS checkout:

```powershell
$target = 'x86_64-pc-windows-msvc'
rustup target add $target
cargo build --locked -p clash-rs --target $target
cargo test --locked -p clash-lib --lib --target $target --no-run --message-format=json > tests.jsonl
cargo tree --locked --target $target -i tun-rs
```

Select `compiler-artifact` records with a non-null `executable` from the JSON;
wrappers/shared target directories can change the actual output path. Select
individual tests using the executable's `--list` and `--exact` options. Capture
the source commit and dirty diff, dependency revisions/features, executable
hash, DLL version/architecture/hash, and fixture hashes. Copy the configuration
and any required runtime/data files as well. Run `clash-rs.exe -t -c qa.yaml`
before `clash-rs.exe -c qa.yaml -l clash.log` in the guest.
An architecture-matched PR CI artifact can replace the local build; record its
source commit and hash in the same way.

Repeat for `i686-pc-windows-msvc` or `aarch64-pc-windows-msvc`. x86 user-space
code can run under WOW64 in the x64 guest. Cross-building ARM64 also requires
ARM64 MSVC, UCRT and Windows SDK libraries; the Rust target alone is insufficient.
For standalone DLL tests/probes, use a matching VC runtime in the guest or build
them with static CRT (`-C target-feature=+crt-static`). The memory-module native
tests accept prebuilt fixtures through `MEMORY_MODULE_FIXTURE_DIR` when the
guest has no compiler. Keep temporary Cargo path patches out of commits and
repeat the build against the final pinned Git revision before publishing.

## 4. Test in layers

| Layer | Checks |
| --- | --- |
| Rust parsing/ownership | Format, Clippy, unit tests, compile-fail lifetime tests and Miri for pure Rust paths; native DLL execution uses Windows tests |
| Ordinary DLL | Load, typed export call, resources, error rollback and automatic unload; for registered images verify `GetModuleHandleExW` and unhooked `RtlPcToFileHeader` resolve to that DLL and stop resolving after unload |
| Wintun control/data plane | Run the same packet-probe EXE with an external DLL, embedded DLL, and embedded DLL after removing the Wintun driver package in a fresh overlay |
| ClashRS | Repeat the intended routing, DNS, TCP/UDP and reload/cleanup scenario through the core using an explicitly recorded guest topology |

Use a standalone tun-rs packet probe: create `192.0.2.1/24`, MTU 1500; send
`wintun-guest-udp-echo` (21 bytes) to `192.0.2.2:41414`. Read the outbound IPv4/UDP
packet from TUN, validate addresses, ports and payload, reverse both endpoints,
write it back, and require the UDP socket to receive the same payload. Swapping
endpoints preserves the checksum sums. No peer machine or guest Ethernet is
needed. Adapter creation alone is insufficient evidence of packet transport.

For the external case, place the architecture-matched official DLL beside the
EXE and explicitly select it. For embedded cases, verify no external DLL is
present. For first installation, remove only Wintun driver packages **inside
that case's disposable guest**, confirm `wintun.inf` is absent before the run
and present after success. A backend probe validates the adapter path; record
ClashRS routing/DNS results separately.

For memory-module, strict-provenance Miri runs cover pure Rust memory operations.
The `iced-x86` decoder runs separately with permissive provenance and Tree
Borrows because of its internal pointer representation; neither mode executes
Windows DLL entry points or validates private loader layouts.

## 5. Preserve evidence and clean up

Save case identity, baseline/build metadata, hashes, guest routes/DNS/adapters,
driver-store state, full commands, exit status, stdout/stderr and assertions in
JSON/JUnit plus raw logs. On a native crash, collect a guest WER dump and inspect
it with WinDbg: record the exception, module/RVA, and compare the identical DLL
under the system loader before changing loader logic. Preserve failed overlays,
result disks and the ARM64 variables file for reproduction.

Request a guest `shutdown /s /t 0` (through QGA or the console); use QMP
`system_powerdown` as a fallback and confirm process exit. A forced kill is a
failed shutdown, not a successful test. Delete successful overlays only after
exporting evidence and confirming host routes/DNS are unchanged.

Protocol details: [QGA reference](https://www.qemu.org/docs/master/interop/qemu-ga-ref.html),
[QMP specification](https://www.qemu.org/docs/master/interop/qmp-spec.html),
[qcow2 images](https://www.qemu.org/docs/master/system/images.html#qcow2).
