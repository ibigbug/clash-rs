"""Run the native TUN regressions in dockur Windows ARM64 and macOS guests."""

import argparse
from pathlib import Path

from paths import DATA
from qemu_test import Profile, open_guest, profile
from qemu_test.evidence import digest, result_report
from qemu_test.libtest import exact_args, verify_libtest
from qemu_test.windows_arm import check_arm_exe, run_arm
from tun_probe import (
    ARM_DLL_SHA,
    verify_arm_probe,
    verify_echo,
)

HERE = Path(__file__).resolve().parent
RELOAD = "tun_reload_restores_on_failure_and_releases_before_dns_bootstrap"
MACOS_RELOAD = "macos_utun_stays_up_during_dns_bootstrap_and_recovers_after_failure"
MACOS_DNS = "macos_utun_routes_udp_and_tcp_dns"


def macos(args, evidence, guest):
    for mode, path, case in (
        ("utun", args.probe, None),
        ("reload", args.reload, MACOS_RELOAD),
        ("dns", args.reload, MACOS_DNS),
    ):
        if not path:
            continue
        arguments = ["utun"] if case is None else exact_args(case)
        result = guest.run_binary(
            path,
            arguments,
            args.timeout,
            system="Darwin",
            architecture="x86_64",
            sudo=True,
        )
        evidence[mode] = result
        if result["exitcode"]:
            raise RuntimeError(f"{mode} exited with {result['exitcode']}")
        output = result["output"]
        if case is None:
            verify_echo(output, "utun")
        else:
            verify_libtest(output, case)


def arm(args, evidence):
    install = args.target == "install-windows-arm"
    files = {}
    if not install:
        check_arm_exe(args.probe)
        if args.reload:
            check_arm_exe(args.reload)
        if args.dll and digest(args.dll) != ARM_DLL_SHA:
            raise ValueError("expected the ARM64 DLL from Wintun 0.14.1")
        files = {
            "probe.exe": args.probe,
            "wintun.dll": args.dll,
            "reload.exe": args.reload,
        }

    def on_report(phase, report):
        hot = phase == "embedded-installed"
        evidence["guest_installed" if hot else "guest"] = report
        if not install:
            verify_arm(
                args.probe,
                None if hot else args.dll,
                None if hot else args.reload,
                report,
                installed=hot,
            )

    run_arm(
        connection=args.connection,
        volume=args.volume,
        iso=getattr(args, "iso", None),
        oem={
            "install.bat": HERE / "guests/windows-arm/install.bat",
            "run.ps1": HERE / "guests/windows-arm/run.ps1",
            "extra.ps1": HERE / "guests/windows-arm/extra.ps1",
        },
        files=files,
        reboots={"embedded-installed": ["probe.exe"]},
        label="CLASHQA",
        timeout=args.timeout,
        evidence=evidence,
        on_report=on_report,
    )


def verify_arm(probe, dll, reload_binary, report, *, installed):
    verify_arm_probe(
        probe,
        dll,
        report,
        installed=installed,
        extra_cases=("reload",) if reload_binary else (),
    )
    if reload_binary:
        if report["interfaces_before"] or report["interfaces_after"]:
            raise ValueError(
                "found residual reload interfaces in the active address or route table"
            )
        if report["reload"].lower() != digest(reload_binary):
            raise ValueError("guest reload hash mismatch")
        case = report["cases"]["reload"]
        if case["exitcode"]:
            raise ValueError(f"reload exited with {case['exitcode']}")
        verify_libtest(case["output"], RELOAD)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="target", required=True)
    install = subs.add_parser(
        "install-windows-arm", help="install an isolated ARM64 evaluation guest"
    )
    windows = subs.add_parser(
        "windows-arm", help="run tests on a private copy of the base"
    )
    mac = subs.add_parser(
        "macos", help="run tests in an installed dockur/macos guest via SSH"
    )
    for sub in (install, windows, mac):
        sub.add_argument("--results", type=Path, default=DATA / "machines/tests/dockur")
        sub.add_argument(
            "--timeout", type=int, default=7200 if sub == install else 1800
        )
    for sub in (install, windows):
        sub.add_argument(
            "--connection", help="Podman connection name (default: active connection)"
        )
        sub.add_argument("--volume", default="clashqa-windows-arm")
    install.add_argument("--iso", type=Path, required=True)
    windows.add_argument(
        "--dll", type=Path, help="official ARM64 Wintun DLL for the external case"
    )
    target = mac.add_mutually_exclusive_group()
    target.add_argument("--profile", default="macos-x64", help="qemu-test inventory profile")
    target.add_argument("--guest", help="attach directly to an OpenSSH alias")
    mac.add_argument("--shutdown", action="store_true", help="stop the configured persistent guest afterwards")
    for sub in (windows, mac):
        sub.add_argument(
            "--probe",
            type=Path,
            help="native echo probe (Windows ARM defaults to the cached test binaries)",
        )
        sub.add_argument(
            "--reload", type=Path, help="native ClashRS tun_reload test executable"
        )
    args = parser.parse_args()
    if args.target == "macos" and not (args.reload or args.probe):
        mac.error(
            "provide --reload for ClashRS tests or --probe for the utun echo test"
        )
    if args.target == "windows-arm" and args.probe is None:
        artifacts = DATA / "machines/tests/dockur/artifacts/arm64"
        args.probe = artifacts / "probe.exe"
        args.dll = args.dll or artifacts / "wintun.dll"
        args.reload = args.reload or artifacts / "reload.exe"
    with result_report(args.target, args.results) as evidence:
        if args.target == "macos":
            target = (Profile(args.guest, "ssh", {"host": args.guest}, Path.cwd())
                      if args.guest else profile(args.profile))
            if target.backend != "ssh":
                raise ValueError("macOS tests require an SSH guest")
            with open_guest(target, results=args.results, shutdown=args.shutdown) as guest:
                evidence["session"] = str(guest.work / "session.json")
                macos(args, evidence, guest)
        else:
            arm(args, evidence)


if __name__ == "__main__":
    main()
