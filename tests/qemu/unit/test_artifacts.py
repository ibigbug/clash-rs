import json
import tomllib
from pathlib import Path

import pytest

from artifacts import PROBE_MANIFEST, ROOT, artifact, cargo_executable


def test_cargo_executable_uses_the_selected_artifact():
    def message(name, kind, executable):
        return json.dumps(
            {
                "reason": "compiler-artifact",
                "target": {"name": name, "kind": [kind]},
                "executable": executable,
            }
        )

    artifact_path = "target/x86_64-pc-windows-msvc/debug/deps/tun_reload-a.exe"
    selected = message("tun_reload", "test", artifact_path)
    messages = "\n".join(
        [
            message("tun_reload", "bin", "target/unrelated.exe"),
            message("tun_reload", "test", None),
            selected,
            '{"reason":"build-finished","success":true}',
        ]
    )
    assert cargo_executable(messages, "tun_reload", "test") == Path(artifact_path)
    with pytest.raises(ValueError, match="0 executables"):
        cargo_executable(messages, "wintun-native-qa", "bin")
    with pytest.raises(ValueError, match="2 executables"):
        cargo_executable(f"{messages}\n{selected}", "tun_reload", "test")


def test_use_an_explicit_artifact(tmp_path):
    binary = tmp_path / "tunnel-test"
    with pytest.raises(FileNotFoundError):
        artifact(binary, "macos-x64", name="tun_reload")
    binary.touch()
    assert artifact(binary, "macos-x64", name="tun_reload") == binary


def test_probe_and_clashrs_lock_the_same_tun_rs_release():
    def versions(lockfile):
        with lockfile.open("rb") as source:
            packages = tomllib.load(source)["package"]
        return {
            package["version"] for package in packages if package["name"] == "tun-rs"
        }

    probe = versions(PROBE_MANIFEST.with_name("Cargo.lock"))
    assert len(probe) == 1
    assert probe == versions(ROOT / "Cargo.lock")
