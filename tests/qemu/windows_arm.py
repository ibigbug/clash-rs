"""Install a Windows ARM64 QEMU baseline or test a private copy of one."""

import argparse
from pathlib import Path

from qemu_test.evidence import result_report
from qemu_test.windows_arm import check_arm_exe, run_arm

from artifacts import HERE
from tun_probe import check_dll, verify_arm

OEM = HERE / "guests/windows-arm"
DEFAULT_VOLUME = "windows-arm64"
REPORT_LABEL = "QEMUTEST"


def run_windows_arm(
    *,
    connection,
    volume,
    results,
    timeout,
    iso=None,
    probe=None,
    dll=None,
    reload_binary=None,
):
    if iso is not None:
        target = "install-windows-arm"
        files, reboots = {}, {}
    else:
        target = "windows-arm"
        check_arm_exe(probe)
        check_arm_exe(reload_binary)
        if dll is not None:
            check_dll(dll, target)
        files = {"probe.exe": probe, "wintun.dll": dll, "reload.exe": reload_binary}
        reboots = {"embedded-installed": ["probe.exe"]}

    with result_report(target, results) as evidence:

        def on_report(phase, report):
            installed = phase == "embedded-installed"
            evidence["guest_installed" if installed else "guest"] = report
            if iso is None:
                verify_arm(
                    probe,
                    None if installed else dll,
                    None if installed else reload_binary,
                    report,
                    installed=installed,
                )

        run_arm(
            connection=connection,
            volume=volume,
            iso=iso,
            oem={name: OEM / name for name in ("install.bat", "run.ps1", "extra.ps1")},
            files=files,
            reboots=reboots,
            label=REPORT_LABEL,
            timeout=timeout,
            evidence=evidence,
            on_report=on_report,
        )


def main():
    parser = argparse.ArgumentParser(
        description="Install a Windows ARM64 test baseline."
    )
    parser.add_argument("--iso", type=Path, required=True)
    parser.add_argument("--connection", help="Podman connection name")
    parser.add_argument("--volume", default=DEFAULT_VOLUME)
    parser.add_argument("--results", type=Path, default=Path("runs"))
    parser.add_argument("--timeout", type=int, default=7200)
    run_windows_arm(**vars(parser.parse_args()))


if __name__ == "__main__":
    main()
