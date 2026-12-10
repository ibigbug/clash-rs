from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_guests


@pytest.mark.parametrize("include_probe", [False, True])
def test_macos_suite_runs_both_clash_cases(monkeypatch, include_probe):
    probe = Path("probe") if include_probe else None
    reload_bin = Path("tun_reload")
    calls = []

    def run_binary(path, arguments, timeout, **options):
        assert options == {"system": "Darwin", "architecture": "x86_64", "sudo": True}
        calls.append((path, arguments))
        return {"exitcode": 0, "output": "guest output"}

    verified = []
    monkeypatch.setattr(
        test_guests, "verify_echo", lambda output, adapter: verified.append(adapter)
    )
    monkeypatch.setattr(
        test_guests, "verify_libtest", lambda output, case: verified.append(case)
    )
    evidence = {}
    test_guests.macos(
        Namespace(guest="macos-qa", probe=probe, reload=reload_bin, timeout=60),
        evidence,
        SimpleNamespace(run_binary=run_binary),
    )
    expected = [test_guests.MACOS_RELOAD, test_guests.MACOS_DNS]
    assert verified == (["utun"] if include_probe else []) + expected
    assert list(evidence) == (["utun"] if include_probe else []) + ["reload", "dns"]
    if include_probe:
        assert calls.pop(0) == (probe, ["utun"])
    assert calls == [(reload_bin, test_guests.exact_args(case)) for case in expected]
