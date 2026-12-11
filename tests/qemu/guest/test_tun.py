from pathlib import Path

import pytest
from qemu_test import Profile, open_guest, profile
from qemu_test.evidence import result_report
from qemu_test.libtest import exact_args

from artifacts import artifact
from tun_probe import check_dll, run_windows_echo, run_windows_reload, verify_case
from windows_arm import run_windows_arm

MACOS_RELOAD = "macos_utun_stays_up_during_dns_bootstrap_and_recovers_after_failure"
MACOS_DNS = "macos_utun_routes_udp_and_tcp_dns"


@pytest.fixture(scope="session")
def options(pytestconfig):
    return pytestconfig.option


@pytest.fixture(scope="session")
def probe(options):
    return artifact(options.probe, options.target)


@pytest.fixture(scope="session")
def reload_binary(options):
    return artifact(options.reload, options.target, reload=True)


def guest_profile(options, backend):
    target = (
        Profile(options.ssh_host, "ssh", {"host": options.ssh_host}, Path.cwd())
        if options.ssh_host
        else profile(options.profile or options.target)
    )
    if target.backend != backend:
        raise ValueError(f"{options.target} requires a {backend} profile")
    return target


@pytest.mark.guest("windows-x64")
def test_windows_reload(options, reload_binary):
    with open_guest(guest_profile(options, "windows-overlay")) as guest:
        run_windows_reload(guest, reload_binary, timeout=options.timeout or 240)


@pytest.mark.guest("windows-x64")
@pytest.mark.parametrize("mode", ["external", "embedded", "embedded-first-install"])
def test_windows_echo(options, probe, mode):
    if mode == "external":
        if options.dll is None:
            pytest.fail(
                "Pass --dll with the amd64 Wintun 0.14.1 DLL for the external case."
            )
        check_dll(options.dll, options.target)
    with open_guest(guest_profile(options, "windows-overlay")) as guest:
        run_windows_echo(guest, mode, probe, options.dll, timeout=options.timeout or 90)


@pytest.mark.guest("windows-arm")
def test_windows_arm(options, probe, reload_binary):
    run_windows_arm(
        connection=options.connection,
        volume=options.volume,
        results=options.results,
        timeout=options.timeout or 1800,
        probe=probe,
        dll=options.dll,
        reload_binary=reload_binary,
    )


@pytest.fixture(scope="module")
def macos_guest(options):
    target = guest_profile(options, "ssh")
    with open_guest(
        target, results=options.results, shutdown=options.shutdown
    ) as guest:
        yield guest


def run_macos(guest, options, mode, binary, case=None):
    with result_report(f"macos-x64-{mode}", options.results) as evidence:
        evidence["session"] = str(guest.work / "session.json")
        result = evidence[mode] = guest.run_binary(
            binary,
            exact_args(case) if case else ["utun"],
            options.timeout or 1800,
            system="Darwin",
            architecture="x86_64",
            sudo=True,
        )
        verify_case(result, mode, case)


@pytest.mark.guest("macos-x64")
def test_macos_echo(options, probe, macos_guest):
    run_macos(macos_guest, options, "utun", probe)


@pytest.mark.guest("macos-x64")
@pytest.mark.parametrize(
    "mode,case", [("reload", MACOS_RELOAD), ("dns", MACOS_DNS)], ids=["reload", "dns"]
)
def test_macos_clashrs(options, reload_binary, macos_guest, mode, case):
    run_macos(macos_guest, options, mode, reload_binary, case)
