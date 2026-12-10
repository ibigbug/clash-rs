# ClashRS QEMU Testing Guide

Run test commands from `tests/qemu`. Run the clone and Cargo build commands from the ClashRS repository root. `uv` loads pinned versions of qemu-test and pytest from [requirements.txt](../../../tests/qemu/requirements.txt).

## Adding QEMU Tests

1. Write a test that exercises the ClashRS behavior inside the guest. The [Rust integration tests](../../../clash-lib/tests/tun_reload.rs) cover TUN reload on Windows and macOS, plus DNS and route restoration on macOS. To send and receive TUN packets directly, reuse the [native probe](../../../tests/qemu/probe/src/main.rs) and [echo assertions](../../../tests/qemu/tun_probe.py).
2. Call `qemu-test` from the corresponding entry point in the table below and upload the artifacts built from the current checkout for the guest architecture. When running a single ignored Rust test, use `qemu_test.libtest.exact_args` to select it and `verify_libtest` to check which tests passed and how many ran. libtest can exit with code 0 even when zero tests match.
3. Record the artifact SHA-256, exit code, and evidence needed for product assertions in the run report. The Windows reload test disables auto-route and checks for residual state by comparing the `reload-*` IPv4 address and route lists. Both lists must be empty before the test and after teardown. The echo tests verify TCP and UDP data traversing TUN.

| Guest | Entry Point | How the Guest Runs |
| --- | --- | --- |
| Windows x64 | `windows` fixture in [test_wintun.py](../../../tests/qemu/test_wintun.py) | `with open_guest(...)` creates a private overlay disk for each test. Reuse `guest.upload`, `guest.execute`, and QGA `powershell` to inspect guest state. The context manager shuts down the guest and cleans up the overlay. |
| macOS x64 | `macos` in [test_guests.py](../../../tests/qemu/test_guests.py) | Attaches to an existing guest via an SSH profile. Runs `x86_64-apple-darwin` artifacts with `guest.run_binary`. The test account must have `sudo -n` permission for the TUN binaries it runs. |
| Windows ARM64 | `arm` in [test_guests.py](../../../tests/qemu/test_guests.py) and [OEM scripts](../../../tests/qemu/guests/windows-arm) | Passes native ARM64 artifacts, reboot stages, and result callbacks to `run_arm`, validating against a private copy of an installed baseline volume. |

## Shared Library and Local Configuration

When running existing tests, the `uv` commands below fetch the pinned version from [requirements.txt](../../../tests/qemu/requirements.txt). To inspect the implementation, read guest setup guides, or modify the shared library, clone it into a sibling directory from the **ClashRS repository root**. Reuse `../qemu-test` if it already exists.

```sh
git clone https://github.com/rust-proxy/qemu-test.git ../qemu-test
```

You can also change the target directory at the end of the command to `./qemu-test` to keep a separate checkout inside the ClashRS repository. If you use this layout, make sure the root [.gitignore](../../../.gitignore) includes `/qemu-test/`. Adjust the `../qemu-test` paths below to `./qemu-test` accordingly.

After cloning, start with `../qemu-test/README.md`. When debugging version-related issues, compare `git -C ../qemu-test rev-parse HEAD` against the SHA at the end of the URL in `requirements.txt`. A fresh clone checks out the shared library's default branch, whereas ClashRS tests use the commit pinned in the requirements file.

Guest installation, disk isolation, SSH/QGA transport, Podman engine selection, and shutdown verification are maintained in [qemu-test](https://github.com/rust-proxy/qemu-test). To extend those capabilities, implement and verify the changes in the shared library first, then pin [requirements.txt](../../../tests/qemu/requirements.txt) to a remotely fetchable full Git SHA that includes them. ClashRS maintains artifact builds, in-guest tests, and product assertions.

Local profiles are configured in the file specified by `QEMU_TEST_CONFIG` or in `~/.config/qemu-test/guests.toml`. When auto-selecting a local engine on a Windows host, Hyper-V Podman takes precedence over WSL Podman. An explicitly configured engine or connection takes priority. Set `CLASH_QEMU_DATA` to the root data directory for ClashRS fixtures and reports, and use `CARGO_TARGET_DIR` to override the Windows x64 build output directory.

## Environment Setup

In Windows PowerShell, set `$env:CLASH_QEMU_DATA` to your existing QEMU data root directory (which must contain `machines` and `fixtures`):

```powershell
$env:CLASH_QEMU_DATA = (Resolve-Path ../../../QEMU).Path  # Existing data directory for this suite
```

## Platform Prerequisites and Notes

- **macOS**: Requires a compliant Apple host and an x86_64 guest with SSH and passwordless `sudo -n` enabled.
- **Windows**: Covers both pre-installed driver and first-time installation scenarios, real TUN lifecycle, and TCP/UDP traffic verification.
  - **x64**: The guest is defined by a qemu-test profile. The existing five-layer disk image in this suite boots from `machines/x64/wintun-qga/qga-base.qcow2`. Preserve the relative backing-file paths when restoring.
  - **ARM**: Uses the `clashqa-windows-arm` volume by default.

## Running and Verifying Tests

First, verify the reporting and assertion logic on the controller host:

```sh
uv run --no-project --python 3.12 --with-requirements requirements.txt python -m pytest -q test_guest_evidence.py test_tun_probe.py
```

Run the guest TUN tests from `tests/qemu`: the profile locates the baseline and engine, and the repository runs the TUN assertions. By default, Windows x64 tests use build outputs under `CLASH_QEMU_DATA/artifacts/windows-x64/target` and `CLASH_QEMU_DATA/fixtures/wintun-0.14.1/wintun.dll`; JUnit reports are written to `CLASH_QEMU_DATA/runs`, and each overlay's `result.json` and `session.json` are written to the profile's `share/runs`. macOS tests specify the output directory with `--results`.

```powershell
./run.ps1 -Mode all -Guest windows-x64
```

Check the four Windows x64 JUnit results along with each test's `result.json` and `session.json`.

### Running Windows ARM Tests

```powershell
uv run --no-project --python 3.12 --with-requirements requirements.txt test_guests.py windows-arm --connection wintun-hyperv --volume clashqa-new-arm
```

Check the guest architecture, first-boot result, and post-driver-install reboot result in the ARM64 report.

### Installing a Windows ARM Guest

```powershell
uv run --no-project --python 3.12 --with-requirements requirements.txt test_guests.py install-windows-arm --connection wintun-hyperv --volume clashqa-new-arm --iso ./windows-arm64.iso
```

### Running macOS Tests

See [qemu-test guest profiles and commands](https://github.com/rust-proxy/qemu-test/blob/main/README.md#guest-profiles-and-commands) for setup instructions. To attach to an existing SSH alias, pass `--guest` and omit `--shutdown`. To shut down the guest after testing, use `--profile` with a configured container. Profile-managed containers can be started with `qemu-test start macos-x64`.

Set the values of `--probe` and `--reload` to the paths of the macOS executables.

```sh
uv run --no-project --python 3.12 --with-requirements requirements.txt python test_guests.py macos --profile macos-x64 --probe ./artifacts/probe-macos --reload ./artifacts/tun_reload
```

This command runs the TUN reload and DNS tests. The DNS test uses the guest's `route` command to confirm `192.0.2.53` routes through the test utun interface, then queries the same domain over UDP and TCP with `dig` to verify both return the same fake IP from the configured pool. After ClashRS exits, it checks that the destination returns to its original egress interface. Passing `--probe` also runs the low-level TCP/UDP echo probe.

Check all three test results and inspect `session.json`. For the command above, `shutdown` must be `not-requested` and `container_exitcode` must be absent. If you append `--shutdown` to the container-backed profile command, require `shutdown` to be `exited` or `stopped` and `container_exitcode` to be 0.

## Artifacts and Results

Place the amd64 DLL from the Wintun 0.14.1 release at `fixtures/wintun-0.14.1/wintun.dll` under the data root. Omit `-UseBuiltProbe` to build the probe and lifecycle tests from the current checkout. By default, ARM64 reads the native `probe.exe`, `wintun.dll`, and `reload.exe` from `machines/tests/dockur/artifacts/arm64`, or you can specify them explicitly with `--probe`, `--dll`, and `--reload`. Both ARM64 and macOS write results to `machines/tests/dockur` by default.

The x64 image chain depends on the following five files from top to bottom, relative to `machines/x64/` under the data root.

1. `wintun-qga/qga-base.qcow2`
2. `wintun-native/guest.qcow2`
3. `verge-tun/tun-overlay.qcow2`
4. `verge-rc2/rc2-desktop.qcow2`
5. `verge-rc2/verge-qa.qcow2`

## Configuring a Windows x64 Host

A Windows host requires Podman, the OpenSSH client, and `uv` (running Python 3.12). When migrating tests, restore the full QGA disk chain from a powered-off backup while keeping the relative layout of all five files intact. The top-level base image already has the QEMU Guest Agent installed and enabled. In this example profile, `share` points to `machines/x64` under the host data directory, `engine_share` is `/wintun-qa/machines/x64`, and `base` is `wintun-qga/qga-base.qcow2`.

Open an elevated PowerShell in `tests/qemu` on the new host to create and start the machine:

```powershell
$env:CONTAINERS_MACHINE_PROVIDER = 'hyperv'
podman machine init --provider hyperv --cpus 4 --memory 6144 --update-connection=false --volume "${env:CLASH_QEMU_DATA}:/wintun-qa" wintun-hyperv
Set-VMProcessor -VMName wintun-hyperv -ExposeVirtualizationExtensions $true
Set-VMMemory -VMName wintun-hyperv -DynamicMemoryEnabled $false -StartupBytes 6GB
podman machine start --update-connection=false wintun-hyperv
```

Ensure Python 3.11+ is available inside the machine and that the user can run Podman and read/write `/dev/kvm`. Because Hyper-V's 9P share does not support the byte-range locks required by QEMU, the first run automatically copies the disk chain into the engine cache directory configured in the profile (~16.2 GiB locally). Subsequent runs reuse the cache based on each layer's relative path, size, and modification time.

## Building Artifacts for Other Architectures from Source

In an environment with the matching Rust toolchain and linker, set the target in the examples below to `aarch64-pc-windows-msvc` or `x86_64-apple-darwin`. Run these from the ClashRS repository root. From the Cargo JSON output of the second command, use the `executable` path from the `compiler-artifact` message whose `target.name` is `tun_reload`.

```sh
cargo build --locked --manifest-path tests/qemu/probe/Cargo.toml --target-dir target --target aarch64-pc-windows-msvc
cargo test --locked -p clash-lib --no-default-features --features tun,wireguard,wind-tuic/aws-lc-rs --test tun_reload --target aarch64-pc-windows-msvc --no-run --message-format=json-render-diagnostics
```

For the Windows ARM64 test with an external DLL, use `wintun/bin/arm64/wintun.dll` from [Wintun 0.14.1](https://www.wintun.net/builds/wintun-0.14.1.zip). On first installation, the OEM task writes to the baseline OS disk. After modifying guest scripts, rebuild the baseline with a new volume name.
