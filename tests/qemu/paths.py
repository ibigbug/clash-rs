import os
from pathlib import Path

PROJECT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("CLASH_QEMU_DATA", PROJECT)).resolve()
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", DATA / "artifacts/windows-x64/target")).resolve()
