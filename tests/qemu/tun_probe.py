"""Native Wintun and utun echo probe and its guest checks."""

import json
import re
import uuid

from qemu_test.evidence import digest
from qemu_test.qga import powershell

ARM_DLL_SHA = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"


def verify_echo(output, interface):
    adapter = r"utun\d+" if interface == "utun" else "TunRsEmbedQA"
    if not re.search(rf"(?m)^opened {adapter} mtu=1500\r?$", output):
        raise ValueError("missing native adapter/MTU evidence")
    for marker in (
        "read outbound UDP payload (21 bytes) from TUN",
        "UDP echo received from 192.0.2.2:41414 (21 bytes)",
        f"TCP peer verified 8192 bytes from {interface} and received client FIN",
        "TCP echo verified from 192.0.2.2:41415 (8192 bytes), EOF received",
    ):
        if marker not in output:
            raise ValueError(f"missing echo evidence: {marker}")


def verify_arm_probe(probe, dll, report, *, installed, extra_cases=()):
    if bool(report["drivers_before"]) != installed or not report["drivers_after"]:
        raise ValueError(f"unexpected Wintun driver state for installed={installed}")
    modes = {"embedded"}
    if dll:
        modes.add("external")
    if modes.union(extra_cases) != report["cases"].keys():
        raise ValueError("guest ran an unexpected set of cases")
    for key, path in (("probe", probe), ("dll", dll)):
        if path and report[key].lower() != digest(path):
            raise ValueError(f"guest {key} hash mismatch")
    for mode in modes:
        case = report["cases"][mode]
        if case["exitcode"]:
            raise ValueError(f"{mode} exited with {case['exitcode']}")
        verify_echo(case["output"], "Wintun")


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


def run_windows_echo(guest, mode, probe, dll, base):
    directory = rf"C:\Windows\Temp\wintun-qa-{uuid.uuid4().hex}"
    exe = directory + r"\probe.exe"
    guest_dll = directory + r"\wintun.dll"
    powershell(
        guest,
        f"New-Item -ItemType Directory -Path '{directory}' -ErrorAction Stop | Out-Null",
    )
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
        "baseline": str(base),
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
            assert (
                before["dll"].lower()
                == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
            )
        report["qga"] = guest.info()["version"]
        result = guest.execute(exe, "external" if mode == "external" else "embedded")
        report["result"] = result
        status = result.get("signal", result.get("exitcode"))
        assert status is not None, result
        report["exit_hex"] = f"0x{status & 0xFFFFFFFF:08X}"
        if mode == "embedded-first-install":
            report["driver_packages_after"] = wintun_packages(guest)
        assert status == 0, f"{report['exit_hex']}: {result['out']} {result['err']}"
        verify_echo(result["out"], "Wintun")
        if mode == "embedded-first-install":
            assert report["driver_packages_after"]
    except Exception as err:
        report["error"] = f"{type(err).__name__}: {err}"
        raise
    finally:
        evidence.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"{mode} {report['exit_hex']} {evidence}", flush=True)
