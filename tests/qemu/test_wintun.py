import json
import uuid

import pytest
from paths import DATA, TARGET
from qemu_test import open_guest
from qemu_test.evidence import digest
from qemu_test.libtest import exact_args, verify_libtest
from qemu_test.qga import powershell
from tun_probe import run_windows_echo


@pytest.fixture
def windows(request):
    with open_guest(request.config.getoption("--guest")) as guest:
        yield guest


def test_clashrs_tun_reload(windows):
    binary = TARGET / "debug/tun_reload.exe"
    case = "tun_reload_restores_on_failure_and_releases_before_dns_bootstrap"
    dest = rf"C:\Windows\Temp\tun-reload-{uuid.uuid4().hex}.exe"
    windows.upload(binary, dest)
    sha256 = powershell(
        windows, f"(Get-FileHash -LiteralPath '{dest}' -Algorithm SHA256).Hash"
    )
    assert sha256.lower() == digest(binary)
    # The Rust test names its adapter reload-<pid>. Query ActiveStore in the guest
    # so stale routes are observable even after the test process has exited.
    network_state = r"""
$ErrorActionPreference = 'Stop'
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object InterfaceAlias -like 'reload-*' | Select-Object InterfaceAlias, IPAddress, PrefixLength)
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object InterfaceAlias -like 'reload-*' | Select-Object InterfaceAlias, DestinationPrefix, NextHop)
@{addresses=$addresses; routes=$routes} | ConvertTo-Json -Compress
"""
    before = json.loads(powershell(windows, network_state))
    assert before == {"addresses": [], "routes": []}, before
    result = windows.execute(
        dest,
        *exact_args(case),
        timeout=240,
    )
    after = json.loads(powershell(windows, network_state))
    evidence = windows.work / "result.json"
    report = {
        "mode": "clashrs-reload",
        "backend": windows.backend,
        "case": case,
        "sha256": sha256,
        "network_before": before,
        "network_after": after,
        "result": result,
    }
    evidence.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"clashrs-reload {evidence}", flush=True)
    assert result.get("exitcode") == 0, result
    # libtest also exits successfully when the exact filter selects zero tests.
    verify_libtest(result["out"], case)
    assert after == before, after


@pytest.mark.parametrize("mode", ["external", "embedded", "embedded-first-install"])
def test_wintun_tcp_udp(windows, mode):
    run_windows_echo(
        windows,
        mode,
        TARGET / "debug/wintun-native-qa.exe",
        DATA / "fixtures/wintun-0.14.1/wintun.dll",
        windows.base,
    )
