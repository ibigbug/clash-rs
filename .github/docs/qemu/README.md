# ClashRS QEMU Testing Guide

Run commands from `tests/qemu`. Run the host-side tests for artifact selection and report validation with `uv run pytest`. Guest tests require an explicit target and a maintainer request.

## Guest setup

[pyproject.toml](../../../tests/qemu/pyproject.toml) pins `qemu-test`. Profiles come from `QEMU_TEST_CONFIG` or `~/.config/qemu-test/guests.toml`. See the [qemu-test profile guide](https://github.com/rust-proxy/qemu-test/blob/main/README.md#guest-profiles-and-commands) for configuration.

- **Windows x64** needs a Windows base disk with QEMU Guest Agent enabled. Each test boots a private overlay. When moving an existing qcow2 baseline, preserve the relative paths of all its backing files. With Hyper-V Podman, `share` and `engine_share` point to the same directory from the controller and engine. The engine caches the disk chain on first use.
- **Windows ARM64** needs an installed base volume, which defaults to `windows-arm64`. The test boots a private copy of that volume.
- **macOS x64** needs a compatible Apple host and an x86_64 guest with SSH and noninteractive `sudo -n` for the test binaries. Pass `--ssh-host` to use an OpenSSH alias in place of `--profile`.

To create a Windows ARM64 baseline, use a new volume name. The [guest scripts](../../../tests/qemu/guests/windows-arm/) and the runner use `QEMUTEST` as the result disk label. If an older baseline expects a different label, update its scripts and startup task or install a fresh baseline. Renaming the Podman volume alone leaves the old task in place.

```sh
uv run python windows_arm.py --iso ./windows-arm64.iso --connection podman-engine --volume windows-arm64
```

## Run guest tests

```sh
uv run pytest guest -s --target windows-x64 --dll ./wintun/bin/amd64/wintun.dll
uv run pytest guest -s --target windows-arm --connection podman-engine --dll ./wintun/bin/arm64/wintun.dll
uv run pytest guest -s --target macos-x64 --profile macos-x64
```

Use the target architecture's DLL from [Wintun 0.14.1](https://www.wintun.net/builds/wintun-0.14.1.zip). Windows x64 requires `--dll` for the external case. On Windows ARM64, passing `--dll` adds the external case to the first boot. Use `--volume` to select a different ARM64 baseline. On Windows x64 and macOS, the profile name defaults to the target name.

Cargo builds only the artifacts needed by the selected tests. Install the Rust target and a compatible linker, or pass `--probe` and `--reload` with prebuilt executables. Build the probe from the current checkout so it emits the completion marker after validating the adapter, MTU, UDP echo, and TCP echo with half-close. The [probe](../../../tests/qemu/probe/src/main.rs) and [Rust integration tests](../../../clash-lib/tests/tun_reload.rs) contain the guest-side assertions.

Use `-k test_windows_reload` to run the Windows x64 lifecycle test by itself or `-k test_macos_clashrs` for the two macOS lifecycle and DNS tests. Use `--collect-only` to list the selected cases and `--junitxml` to save pytest results.

Run `uv run pytest guest -s --target windows-x64 -k test_windows_strict_route` to check strict routing in isolation. The test checks loopback traffic, native and hijacked DNS, replies from an off-TUN peer, and Windows Filtering Platform cleanup across reload, TUN disable, and process termination. Cargo builds the peer probe and ClashRS executable. Use `--probe` and `--clash-bin` to supply binaries built from the current checkout.

## Check guest results

- **Windows x64** runs the external DLL, embedded DLL, embedded first install, ClashRS reload, and strict routing cases. The reload case checks for leftover IPv4 addresses and routes on `reload-*` interfaces. Read each overlay's `result.json` and `session.json` under the profile's `share/runs`. Each overlay should report `shutdown` as `stopped`.
- **Windows ARM64** reports first boot with driver installation and ClashRS reload, then reboots with the installed driver to repeat the embedded echo test. Check both phases in `result.json` under `runs/` or the directory passed to `--results`.
- **macOS x64** shares one SSH session across the echo, reload, and DNS cases. The DNS case checks both UDP and TCP and verifies route restoration. Read each `result.json` and the shared `session.json` under `runs/` or the directory passed to `--results`. By default `shutdown` is `not-requested`. With `--shutdown` and a container-backed profile, check for `exited` or `stopped` and `container_exitcode` of `0`.
