import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from qemu_test.libtest import exact_args

from guest.test_tun import MACOS_DNS, MACOS_RELOAD, run_macos
from windows_arm import OEM, REPORT_LABEL


def test_arm_installer_uses_host_report_label():
    installer = (OEM / "install.bat").read_text(encoding="utf-8")
    assert f'-Label {REPORT_LABEL}"' in installer


@pytest.mark.parametrize(
    "mode,case", [("utun", None), ("reload", MACOS_RELOAD), ("dns", MACOS_DNS)]
)
def test_macos_records_each_result(tmp_path, mode, case):
    executable = Path("tun_reload" if case else "probe")
    output = (
        f"test {case} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;"
        if case
        else "tun-echo: ok\n"
    )

    def run_binary(path, arguments, timeout, **options):
        assert options == {"system": "Darwin", "architecture": "x86_64", "sudo": True}
        assert timeout == 60
        assert path == executable
        assert arguments == (exact_args(case) if case else ["utun"])
        return {"exitcode": 0, "output": output}

    guest = SimpleNamespace(run_binary=run_binary, work=tmp_path / "session")
    options = SimpleNamespace(timeout=60, results=tmp_path)
    run_macos(guest, options, mode, executable, case)
    (path,) = tmp_path.glob(f"macos-x64-{mode}-*/result.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["passed"]
    assert report[mode]["output"] == output
    assert Path(report["session"]) == guest.work / "session.json"
