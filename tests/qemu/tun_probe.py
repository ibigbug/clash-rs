"""Native Wintun and utun echo probe and its guest checks."""

import json
import uuid

from qemu_test.evidence import digest
from qemu_test.libtest import exact_args, verify_libtest
from qemu_test.qga import powershell

RELOAD = "tun_reload_restores_on_failure_and_releases_before_dns_bootstrap"
WINTUN_DLL_SHA = {
    "windows-x64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    "windows-arm": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

NETWORK_STATE = r"""
$ErrorActionPreference = 'Stop'
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object InterfaceAlias -like 'reload-*' | Select-Object InterfaceAlias, IPAddress, PrefixLength)
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object InterfaceAlias -like 'reload-*' | Select-Object InterfaceAlias, DestinationPrefix, NextHop)
@{addresses=$addresses; routes=$routes} | ConvertTo-Json -Compress
"""


def check_dll(path, target):
    if digest(path) != WINTUN_DLL_SHA[target]:
        raise ValueError(f"expected the {target} DLL from Wintun 0.14.1: {path}")


def verify_echo(output):
    if "tun-echo: ok" not in output.splitlines():
        raise ValueError("missing TUN echo completion marker")


def verify_case(result, mode, case=None):
    output = result["output"]
    if result["exitcode"] != 0:
        raise ValueError(f"{mode} exited with {result['exitcode']}\n{output}")
    if case is None:
        verify_echo(output)
    else:
        verify_libtest(output, case)


def run_windows_reload(guest, binary, *, timeout):
    path = guest.work / "result.json"
    report = {"mode": "clashrs-reload", "backend": guest.backend, "case": RELOAD}
    empty = {"addresses": [], "routes": []}
    try:
        before = report["network_before"] = json.loads(powershell(guest, NETWORK_STATE))
        if before != empty:
            raise ValueError(
                f"unexpected reload addresses or routes before the test: {before}"
            )
        result = report["result"] = guest.run_binary(
            binary, exact_args(RELOAD), timeout
        )
        report["sha256"] = result["sha256"]
        after = report["network_after"] = json.loads(powershell(guest, NETWORK_STATE))
        verify_case(result, "reload", RELOAD)
        if after != empty:
            raise ValueError(
                f"residual reload addresses or routes after teardown: {after}"
            )
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(path, flush=True)


def verify_arm(probe, dll, reload_binary, report, *, installed):
    if bool(report["drivers_before"]) != installed or not report["drivers_after"]:
        raise ValueError(f"unexpected Wintun driver state for installed={installed}")
    cases = {"embedded": None}
    if dll:
        cases["external"] = None
    if reload_binary:
        cases["reload"] = RELOAD
    if cases.keys() != report["cases"].keys():
        raise ValueError("guest ran an unexpected set of cases")
    for key, path in (("probe", probe), ("dll", dll), ("reload", reload_binary)):
        if path and report[key].lower() != digest(path):
            raise ValueError(f"guest {key} hash mismatch")
    if reload_binary and (report["interfaces_before"] or report["interfaces_after"]):
        raise ValueError(
            "found residual reload interfaces in the active address or route table"
        )
    for mode, case in cases.items():
        verify_case(report["cases"][mode], mode, case)


DRIVER_PACKAGES = r"""
@(Get-WindowsDriver -Online -ErrorAction Stop | Where-Object {
    [IO.Path]::GetFileName($_.OriginalFileName) -eq 'wintun.inf'
})
""".strip()


def wintun_packages(guest):
    return json.loads(
        powershell(
            guest,
            f"ConvertTo-Json -Compress -InputObject @(({DRIVER_PACKAGES}).Driver | Where-Object {{ $_ }})",
        )
    )


def make_windows_directory(guest, directory):
    created = guest.execute(
        r"C:\Windows\System32\cmd.exe", "/D", "/C", f"mkdir {directory}"
    )
    if created.get("exitcode") != 0:
        raise RuntimeError(f"could not create guest directory {directory}: {created}")


def run_windows_echo(guest, mode, probe, dll, *, timeout=90):
    directory = rf"C:\Windows\Temp\wintun-qa-{uuid.uuid4().hex}"
    exe = directory + r"\probe.exe"
    guest_dll = directory + r"\wintun.dll"
    make_windows_directory(guest, directory)
    guest.upload(probe, exe)
    if mode == "external":
        guest.upload(dll, guest_dll)
    if mode == "embedded-first-install":
        powershell(
            guest,
            f"""$ErrorActionPreference = 'Stop'
foreach ($pkg in {DRIVER_PACKAGES}) {{
    pnputil /delete-driver $pkg.Driver /uninstall | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw "pnputil returned $LASTEXITCODE" }}
}}""",
        )
        assert wintun_packages(guest) == []
    before = json.loads(
        powershell(
            guest,
            f"""
$ErrorActionPreference='Stop'
$hasDll = Test-Path -LiteralPath '{guest_dll}' -PathType Leaf
$dllHash = if ($hasDll) {{ (Get-FileHash -LiteralPath '{guest_dll}').Hash }} else {{ '' }}
@{{exe=(Get-FileHash -LiteralPath '{exe}').Hash; hasDll=$hasDll; dll=$dllHash;
   os=[Environment]::OSVersion.Version.ToString(); account=[Security.Principal.WindowsIdentity]::GetCurrent().Name;
   driverService=[bool](Get-Service Wintun -ErrorAction SilentlyContinue)}} | ConvertTo-Json -Compress""",
        )
    )
    report = {
        "mode": mode,
        "backend": guest.backend,
        "baseline": str(guest.base),
        "sha256": before["exe"],
        "guest_before": before,
        "exit_hex": None,
    }
    evidence = guest.work / "result.json"
    if mode == "embedded-first-install":
        report["driver_packages_before"] = []
    try:
        assert before["exe"].lower() == digest(probe)
        assert before["hasDll"] is (mode == "external")
        if mode == "external":
            assert before["dll"].lower() == WINTUN_DLL_SHA["windows-x64"]
        report["qga"] = guest.info()["version"]
        result = guest.execute(
            exe, "external" if mode == "external" else "embedded", timeout=timeout
        )
        report["result"] = result
        status = result.get("signal", result.get("exitcode"))
        assert status is not None, result
        report["exit_hex"] = f"0x{status & 0xFFFFFFFF:08X}"
        if mode == "embedded-first-install":
            report["driver_packages_after"] = wintun_packages(guest)
        assert status == 0, f"{report['exit_hex']}: {result['out']} {result['err']}"
        verify_echo(result["out"])
        if mode == "embedded-first-install":
            assert report["driver_packages_after"]
    except Exception as err:
        report["error"] = f"{type(err).__name__}: {err}"
        raise
    finally:
        evidence.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"{mode} {report['exit_hex']} {evidence}", flush=True)
