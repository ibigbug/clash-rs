import ipaddress
import json
import uuid
from contextlib import suppress

import pytest
from qemu_test import open_guest
from qemu_test.evidence import digest
from qemu_test.qga import powershell

from artifacts import HERE
from tun_probe import make_windows_directory

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def assert_strict_route(report):
    empty = {"filters": [], "tun": {"addresses": [], "routes": []}}
    loopback = dict.fromkeys(("tcp4", "udp4", "tcp6", "udp6"), "received")
    blocked = {"AccessDenied", "TimedOut"}
    dhcpv6 = {
        "FWPM_CONDITION_IP_PROTOCOL": 17,
        "FWPM_CONDITION_IP_LOCAL_PORT": 546,
        "FWPM_CONDITION_IP_REMOTE_PORT": 547,
        "FWPM_CONDITION_IP_REMOTE_ADDRESS": "ff02::1:2/128",
    }
    assert report["before"] == report["after_disable"] == empty
    previous_ids = set()
    matrix = (
        ("hijack", False, False),
        ("hijack", False, True),
        ("hijack", True, True),
        ("native", False, True),
        ("native", True, True),
    )
    for row, (mode, ipv6, strict) in zip(report["cases"], matrix, strict=True):
        assert (row["mode"], row["v6"], row["strict"]) == (mode, ipv6, strict)
        assert row["loopback"] == loopback, row
        ids = {rule["id"] for rule in row["filters"]}
        assert bool(ids) == strict and ids.isdisjoint(previous_ids), row
        previous_ids = ids
        assert any(
            rule["layer"] == "FWPM_LAYER_ALE_AUTH_CONNECT_V6"
            and rule["action"] == "FWP_ACTION_PERMIT"
            and rule["conditions"] == dhcpv6
            for rule in row["filters"]
        ) == (strict and not ipv6), row
        dns_rules = {
            (rule["layer"], rule["conditions"].get("FWPM_CONDITION_IP_PROTOCOL"))
            for rule in row["filters"]
            if rule["action"] == "FWP_ACTION_BLOCK"
            and rule["conditions"].get("FWPM_CONDITION_IP_REMOTE_PORT") == 53
        }
        expected_dns_rules = {
            (f"FWPM_LAYER_ALE_AUTH_CONNECT_V{family}", transport)
            for family in (4, 6)
            for transport in (6, 17)
        }
        assert dns_rules == (expected_dns_rules if strict else set()), row

        expected_transports = set(loopback) if ipv6 else {"tcp4", "udp4"}
        tun_dns = row["tun_dns"]
        assert set(tun_dns) == expected_transports, row
        assert len(set(tun_dns.values())) == 1, row
        assert ipaddress.ip_address(tun_dns["udp4"]) in ipaddress.ip_network(
            "198.18.42.0/24"
        ), row

        for target in ("ipv4", "ula", "link_local", "global", "excluded"):
            assert row["peer_routes"][target] == ["StrictRoutePeerQA"], row
            observed = row["peer_udp"][target]
            if strict and not ipv6 and target == "global":
                assert observed in blocked, row
            else:
                assert observed == "echo", row
        for target in ("dns4", "dns6"):
            expected = blocked if strict else {"echo"}
            assert row["peer_udp"][target] in expected, row

    assert report["before_kill"]
    assert previous_ids.isdisjoint(rule["id"] for rule in report["before_kill"])
    after_kill = report["after_kill"]
    assert after_kill["filters"] == []
    assert after_kill["loopback"] == loopback
    assert [after_kill[key] for key in ("dns4", "dns6", "ipv6")] == ["echo"] * 3


@pytest.mark.guest("windows-x64")
def test_windows_strict_route(options, clash_binary, probe, guest_profile):
    script = HERE / "guests/windows-x64/strict-route.ps1"
    files = {
        "clash-rs.exe": clash_binary,
        "probe.exe": probe,
        "strict-route.ps1": script,
    }
    hashes = {
        name: digest(path) for name, path in files.items() if name.endswith(".exe")
    }
    with open_guest(guest_profile) as guest:
        evidence = guest.work / "result.json"
        print(f"clashrs-strict-route {evidence}", flush=True)
        record = {
            "mode": "clashrs-strict-route",
            "profile": guest_profile.name,
            "backend": guest.backend,
        }
        directory = rf"C:\Windows\Temp\strict-route-{uuid.uuid4().hex}"
        read_report = f"Get-Content -LiteralPath '{directory}\\result.json' -Raw"
        try:
            make_windows_directory(guest, directory)
            for name, path in files.items():
                guest.upload(path, rf"{directory}\{name}")
            result = guest.execute(
                POWERSHELL,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                rf"{directory}\strict-route.ps1",
                timeout=options.timeout or 240,
            )
            guest_output = powershell(guest, read_report)
        except Exception as error:
            record["error"] = str(error)
            with suppress(Exception):
                record["guest"] = json.loads(
                    powershell(guest, read_report).lstrip("\ufeff")
                )
            with suppress(Exception):
                diagnostics = guest.execute(
                    POWERSHELL,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"Set-Location -LiteralPath '{directory}'; "
                    "Get-Content -LiteralPath phase.txt,clash.log -Tail 20 -ErrorAction SilentlyContinue",
                    timeout=10,
                )
                record["diagnostics"] = diagnostics["out"]
            evidence.write_text(json.dumps(record, indent=2), encoding="utf-8")
            raise
        try:
            report = json.loads(guest_output.lstrip("\ufeff"))
        except json.JSONDecodeError:
            report = None
        record.update(
            {
                "exitcode": result.get("exitcode"),
                "stderr": result["err"],
                "guest": report,
                "guest_output": guest_output if report is None else None,
            }
        )
        if result.get("exitcode") != 0:
            with suppress(Exception):
                record["clash_log"] = powershell(
                    guest,
                    f"Get-Content -LiteralPath '{directory}\\clash.log' -Tail 20 -ErrorAction SilentlyContinue",
                )
        evidence.write_text(json.dumps(record, indent=2), encoding="utf-8")
        assert result.get("exitcode") == 0, result["err"]
        assert report is not None, result
        assert report["hashes"] == hashes
        assert_strict_route(report)
