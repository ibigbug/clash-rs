"""Build native guest executables, or use explicitly supplied artifacts."""

import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TARGETS = {
    "windows-x64": "x86_64-pc-windows-msvc",
    "windows-arm": "aarch64-pc-windows-msvc",
    "macos-x64": "x86_64-apple-darwin",
}
PROBE_MANIFEST = HERE / "probe/Cargo.toml"
CARGO_ARTIFACTS = {
    "wintun-native-qa": ("bin", ["build", "--manifest-path", str(PROBE_MANIFEST)]),
    "tun_reload": (
        "test",
        [
            "test",
            "-p",
            "clash-lib",
            "--no-default-features",
            "--features",
            "tun,wireguard,wind-tuic/aws-lc-rs",
            "--test",
            "tun_reload",
            "--no-run",
        ],
    ),
    "clash-rs": (
        "bin",
        [
            "build",
            "-p",
            "clash-rs",
            "--no-default-features",
            "--features",
            "tun,wireguard,tuic",
        ],
    ),
}


def cargo_executable(messages, name, kind):
    artifacts = []
    for line in messages.splitlines():
        message = json.loads(line)
        if message["reason"] != "compiler-artifact":
            continue
        target = message["target"]
        if target["name"] == name and kind in target["kind"] and message["executable"]:
            artifacts.append(Path(message["executable"]))
    if len(artifacts) != 1:
        raise ValueError(f"Cargo produced {len(artifacts)} executables for {name}")
    return artifacts[0]


def artifact(supplied, guest, *, name="wintun-native-qa"):
    if supplied is not None:
        if not supplied.is_file():
            raise FileNotFoundError(supplied)
        return supplied.resolve()

    kind, command = CARGO_ARTIFACTS[name]
    result = subprocess.run(
        [
            "cargo",
            *command,
            "--locked",
            "--target",
            TARGETS[guest],
            "--message-format=json-render-diagnostics",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        check=True,
    )
    return cargo_executable(result.stdout, name, kind)
