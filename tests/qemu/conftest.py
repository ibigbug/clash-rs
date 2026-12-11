from pathlib import Path

import pytest
from qemu_test import Profile, profile

from artifacts import TARGETS, artifact
from windows_arm import DEFAULT_VOLUME


def pytest_addoption(parser):
    group = parser.getgroup("ClashRS guests")
    group.addoption(
        "--target", choices=tuple(TARGETS), help="platform for tests in guest/"
    )
    group.addoption(
        "--profile", help="qemu-test inventory profile (defaults to the target)"
    )
    group.addoption("--ssh-host", help="OpenSSH alias for macOS without a profile")
    group.addoption("--probe", type=Path, help="use a prebuilt native echo probe")
    group.addoption("--reload", type=Path, help="use a prebuilt tun_reload executable")
    group.addoption(
        "--clash-bin",
        type=Path,
        help="use a prebuilt ClashRS executable for strict routing",
    )
    group.addoption("--dll", type=Path, help="Wintun 0.14.1 DLL for the external case")
    group.addoption(
        "--results",
        type=Path,
        default=Path("runs"),
        help="ARM64 and macOS report directory",
    )
    group.addoption(
        "--timeout", type=int, help="guest command or ARM64 boot timeout in seconds"
    )
    group.addoption("--connection", help="Podman connection for Windows ARM64")
    group.addoption(
        "--volume", default=DEFAULT_VOLUME, help="installed Windows ARM64 base volume"
    )
    group.addoption(
        "--shutdown", action="store_true", help="stop the macOS profile after testing"
    )


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "guest(platform): runs on the specified QEMU guest"
    )


@pytest.fixture(scope="session")
def options(pytestconfig):
    return pytestconfig.option


@pytest.fixture(scope="session")
def probe(options):
    return artifact(options.probe, options.target)


@pytest.fixture(scope="session")
def reload_binary(options):
    return artifact(options.reload, options.target, name="tun_reload")


@pytest.fixture(scope="session")
def clash_binary(options):
    return artifact(options.clash_bin, options.target, name="clash-rs")


@pytest.fixture(scope="session")
def guest_profile(options):
    backend = {"windows-x64": "windows-overlay", "macos-x64": "ssh"}[options.target]
    target = (
        Profile(options.ssh_host, "ssh", {"host": options.ssh_host}, Path.cwd())
        if options.ssh_host
        else profile(options.profile or options.target)
    )
    if target.backend != backend:
        raise ValueError(f"{options.target} requires a {backend} profile")
    return target


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    target = config.getoption("--target")
    selected, deselected = [], []
    guest_tests = False
    for item in items:
        marker = item.get_closest_marker("guest")
        if marker:
            guest_tests = True
            if target is None:
                raise pytest.UsageError("Choose --target to run tests in guest/.")
        if not marker or marker.args == (target,):
            selected.append(item)
        else:
            deselected.append(item)
    if deselected:
        items[:] = selected
        config.hook.pytest_deselected(items=deselected)

    if not target:
        return
    if not guest_tests:
        raise pytest.UsageError("Select guest/ when using --target.")
    timeout = config.getoption("--timeout")
    if timeout is not None and timeout <= 0:
        raise pytest.UsageError("--timeout must be positive.")
    if config.getoption("--ssh-host") and (
        target != "macos-x64" or config.getoption("--profile")
    ):
        raise pytest.UsageError(
            "--ssh-host selects a macOS guest in place of --profile."
        )
    if config.getoption("--shutdown") and (
        target != "macos-x64" or config.getoption("--ssh-host")
    ):
        raise pytest.UsageError("--shutdown requires a container-backed macOS profile.")
