import json
from unittest.mock import Mock

import pytest
from qemu_test.libtest import exact_args

import tun_probe
from tun_probe import (
    RELOAD,
    run_windows_echo,
    run_windows_reload,
    verify_arm,
    verify_echo,
)


@pytest.mark.parametrize("installed,before", [(False, ["oem7.inf"]), (True, [])])
def test_require_correct_starting_driver_state(installed, before):
    report = {"drivers_before": before, "drivers_after": ["oem7.inf"]}
    with pytest.raises(ValueError, match="driver state"):
        verify_arm(None, None, None, report, installed=installed)


def test_echo_requires_a_complete_success_marker():
    verify_echo("opened adapter\r\ntun-echo: ok\r\n")
    for output in ("opened adapter", "unexpected tun-echo: ok", "tun-echo: okay"):
        with pytest.raises(ValueError, match="completion marker"):
            verify_echo(output)


@pytest.mark.parametrize("case_ran,residue", [(False, False), (True, True)])
def test_windows_reload_preserves_failed_checks(
    tmp_path, monkeypatch, case_ran, residue
):
    before = {"addresses": [], "routes": []}
    after = {"addresses": ["reload-42"] if residue else [], "routes": []}
    monkeypatch.setattr(
        tun_probe, "powershell", Mock(side_effect=map(json.dumps, (before, after)))
    )
    guest = Mock(work=tmp_path, backend="windows-overlay")
    guest.run_binary.return_value = {
        "sha256": "test-sha",
        "exitcode": 0,
        "output": (
            f"test {RELOAD} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;"
            if case_ran
            else "test result: ok. 0 passed; 0 failed; 0 ignored;"
        ),
    }
    binary = tmp_path / "tun_reload.exe"
    message = "after teardown" if residue else "exact test"
    with pytest.raises(ValueError, match=message):
        run_windows_reload(guest, binary, timeout=240)
    guest.run_binary.assert_called_once_with(binary, exact_args(RELOAD), 240)

    report = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
    assert report["sha256"] == "test-sha"
    assert report["network_before"] == before
    assert report["network_after"] == after
    assert message in report["error"]


def test_windows_echo_timeout_preserves_evidence(tmp_path, monkeypatch):
    probe = tmp_path / "probe.exe"
    probe.write_bytes(b"probe")
    before = {"exe": tun_probe.digest(probe).upper(), "hasDll": False}
    monkeypatch.setattr(tun_probe, "powershell", Mock(return_value=json.dumps(before)))
    guest = Mock(work=tmp_path, backend="windows-overlay", base="base")
    guest.info.return_value = {"version": "test"}
    guest.execute.side_effect = [
        {"exitcode": 0},
        TimeoutError("guest process did not exit"),
    ]

    with pytest.raises(TimeoutError, match="guest process did not exit"):
        run_windows_echo(guest, "embedded", probe, None)

    directory = guest.upload.call_args.args[1].removesuffix(r"\probe.exe")
    assert guest.execute.call_args_list[0].args == (
        r"C:\Windows\System32\cmd.exe",
        "/D",
        "/C",
        f"mkdir {directory}",
    )
    report = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
    assert report["sha256"] == before["exe"]
    assert report["guest_before"] == before
    assert report["exit_hex"] is None
    assert "guest process did not exit" in report["error"]
