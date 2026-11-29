#!/usr/bin/env python3
"""Measure two prebuilt proxy cores through their named TCP tunnel listeners."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import math
import os
from pathlib import Path
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

from throughput_fixtures import NETSHOOT, make_suite


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def start_server(engine, stack, directory, network, name, server, log):
    args = [engine, "run", "-d", "--network", network, "--network-alias", name]
    mounts = dict(server.mounts)
    config_dir = directory / name
    config_dir.mkdir()
    for target, content in server.configs.items():
        path = config_dir / Path(target).name
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        if name == "ssh":
            # LinuxServer's init scripts edit the sshd configuration in place.
            args.extend(["-v", f"{config_dir}:/config/sshd"])
        else:
            mounts[target] = path
    for target, path in mounts.items():
        args.extend(["-v", f"{path}:{target}:ro"])
    if name == "ssh" and os.getuid() != 0:
        args.extend(["-e", f"PUID={os.getuid()}", "-e", f"PGID={os.getgid()}"])
    for key, value in server.env.items():
        args.extend(["-e", f"{key}={value}"])
    if server.entrypoint:
        args.extend(["--entrypoint", server.entrypoint])
    start = subprocess.run([*args, server.image, *server.command], stdout=subprocess.PIPE,
                           stderr=log, text=True)
    if start.returncode:
        raise RuntimeError(f"could not start {name}; see throughput-servers.log")
    container = start.stdout.strip()
    stack.callback(subprocess.run, [engine, "rm", "-fv", container], stdout=subprocess.DEVNULL)

    def save_log():
        print(f"--- {name} ---", file=log, flush=True)
        subprocess.run([engine, "logs", "--tail", "40", container], stdout=log, stderr=log)

    stack.callback(save_log)
    if server.netem:
        command(engine, "run", "--rm", "--cap-add", "NET_ADMIN", "--network",
                f"container:{container}", NETSHOOT, "tc", "qdisc", "add", "dev", "eth0",
                "root", "netem", "delay", "50ms", "loss", "1%")
    info = json.loads(command(engine, "inspect", container))[0]
    endpoint = info["NetworkSettings"]["Networks"][network]
    if not endpoint["IPAddress"] or not info["State"]["Running"]:
        raise RuntimeError(f"{name} exited or has no bridge IP; see the server log")
    return endpoint


def core_config(cases, addresses, target):
    proxies, listeners = [], []
    for index, case in enumerate(cases):
        proxies.append({"name": case.label, "server": addresses[case.server], "port": case.port,
                        **case.options})
        listeners.append({"name": f"in-{case.label}", "type": "tunnel", "network": ["tcp"],
                          "listen": "127.0.0.1", "port": 20000 + index,
                          "target": target, "proxy": case.label})
    return {"mode": "rule", "log-level": "warning", "listeners": listeners, "proxies": proxies,
            "rules": ["MATCH,REJECT"]}


@contextmanager
def running(args, log):
    with subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def wait_for_listeners(proc, ports):
    # Opening a probe connection to a tunnel would reach the iperf control socket.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited during startup ({proc.returncode})")
        sockets = set()
        for fd in Path(f"/proc/{proc.pid}/fd").iterdir():
            try:
                sockets.add(os.readlink(fd))
            except FileNotFoundError:
                pass  # A connection closed between listing descriptors and reading the link.
        listening = set()
        for table in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in Path(table).read_text().splitlines()[1:]:
                fields = line.split()
                if fields[3] == "0A" and f"socket:[{fields[9]}]" in sockets:
                    listening.add(int(fields[1].split(":")[1], 16))
        if ports <= listening:
            return
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for listening ports {sorted(ports - listening)}")


def receiver_mbps(client, server, peer, reverse):
    if client.get("error"):
        raise ValueError(client["error"])
    # The client receives the server's counters before it closes the control
    # stream. Some proxies deliver EOF before the final IPERF_DONE byte.
    if server.get("error") not in (None, "the client has unexpectedly closed the connection"):
        raise ValueError(server["error"])
    streams = server["start"]["connected"]
    if not streams or any(stream["remote_host"] != peer for stream in streams):
        raise ValueError(f"iperf3 server expected a data connection from proxy {peer}, got {streams}")
    # A successful client result certifies the iperf3 exchange completed.
    # Use the receiver's own counters and require a completed client summary.
    if client["end"]["sum_received"]["bytes"] <= 0:
        raise ValueError("client reported no received data")
    rx = (client if reverse else server)["end"]["sum_received"]
    bps = rx["bits_per_second"]
    if not math.isfinite(bps) or bps <= 0 or rx["bytes"] <= 0:
        raise ValueError(f"invalid iperf3 receiver result: {rx}")
    return bps / 1_000_000


def measure(port, gateway, peer, duration, reverse):
    args = ["iperf3", "-4", "-J", "-i", "0", "-c", "127.0.0.1", "-p", str(port), "-t", str(duration)]
    if reverse:
        args.append("-R")
    # A fresh single-shot server prevents an interrupted control connection in one
    # tunnel from leaving the shared endpoint busy for the next measurement.
    with running(["iperf3", "-4", "-s", "-1", "-J", "-i", "0", "-B", gateway, "-p", "5201"],
                 subprocess.PIPE) as meter:
        wait_for_listeners(meter, {5201})
        run = subprocess.run(args, capture_output=True, text=True, timeout=duration + 30)
        try:
            client = json.loads(run.stdout)
            if client.get("error"):
                raise ValueError(client["error"])
            run.check_returncode()
            output, _ = meter.communicate(timeout=10)
            server = json.loads(output)
            if meter.returncode and not server.get("error"):
                raise ValueError(f"iperf3 server exited with status {meter.returncode}")
            return receiver_mbps(client, server, peer, reverse)
        except (KeyError, ValueError) as exc:
            raise RuntimeError(f"iperf3: {exc}; {run.stderr.strip()}") from exc


def measure_direction(port, gateway, peer, args, direction, log):
    samples = []
    for _ in range(args.runs):
        for attempt in range(2):
            try:
                rate = measure(port, gateway, peer, args.duration, direction == "download")
                samples.append(rate)
                break
            except (RuntimeError, subprocess.SubprocessError) as exc:
                if attempt:
                    raise
                print(f"port {port} {direction}: retrying failed sample ({exc})", file=log)
                time.sleep(1)
    return statistics.median(samples), statistics.stdev(samples) if len(samples) > 1 else 0


def benchmark_core(core, binary, config, config_file, cases, addresses, gateway, args, results):
    log_path = args.output.parent / f"throughput-{core}.log"
    failures = []
    with log_path.open("w", buffering=1) as log:
        workdir = config_file.parent / core
        workdir.mkdir()
        switches = ["-d", workdir, "-f" if core == "mihomo" else "-c", config_file]
        with running([binary, *switches], log) as proc:
            wait_for_listeners(proc, {entry["port"] for entry in config["listeners"]})
            for case, inbound in zip(cases, config["listeners"], strict=True):
                row = {"core": core, "label": case.label, "runs": args.runs,
                       "duration_seconds": args.duration}
                if case.label.endswith("-netem"):
                    row["netem"] = "50ms 1%loss"
                try:
                    for direction in ("upload", "download"):
                        rate, stdev = measure_direction(inbound["port"], gateway, addresses[case.egress],
                                                        args, direction, log)
                        row[direction + "_mbps"] = rate
                        row[direction + "_stdev_mbps"] = stdev
                    print(json.dumps(row), file=results, flush=True)
                    message = f"upload {row['upload_mbps']:.1f}, download {row['download_mbps']:.1f} Mbps"
                except (RuntimeError, subprocess.SubprocessError) as exc:
                    failures.append(case.label)
                    message = f"FAILED {direction}: {exc}"
                print(f"{core}/{case.label}: {message}", flush=True)
                print(f"{case.label}: {message}", file=log)
    return failures


def run(args):
    engine = os.environ.get("CONTAINER_ENGINE", "docker")
    with tempfile.TemporaryDirectory(prefix="proxy-throughput-") as tmp, ExitStack() as stack:
        directory = Path(tmp)
        identity = directory / "id_ed25519"
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(identity))
        servers, cases = make_suite(str(uuid.uuid4()), secrets.token_hex(16), identity.read_text(),
                                    identity.with_suffix(".pub").read_text().strip())
        if args.case:
            missing = set(args.case) - {case.label for case in cases}
            if missing:
                raise ValueError(f"unknown cases: {sorted(missing)}")
            cases = [case for case in cases if case.label in args.case]

        network = "throughput-" + uuid.uuid4().hex[:12]
        command(engine, "network", "create", network)
        stack.callback(subprocess.run, [engine, "network", "rm", network], stdout=subprocess.DEVNULL)
        required = {name for case in cases for name in (case.server, case.egress)}
        endpoints = {}
        server_log = stack.enter_context((args.output.parent / "throughput-servers.log").open("w"))
        for name, server in servers.items():
            if name in required:
                print(f"Starting {name}", flush=True)
                endpoints[name] = start_server(engine, stack, directory, network, name, server, server_log)
        addresses = {name: ep["IPAddress"] for name, ep in endpoints.items()}
        gateway = next(iter(endpoints.values()))["Gateway"]
        config = core_config(cases, addresses, f"{gateway}:5201")
        config_file = directory / "config.yaml"
        config_file.write_text(json.dumps(config, indent=2))
        failures = []
        with args.output.open("w") as results:
            for core, binary in (("clash-rs", args.clash_rs), ("mihomo", args.mihomo)):
                try:
                    failures.extend(benchmark_core(core, binary, config, config_file, cases,
                                                   addresses, gateway, args, results))
                except (OSError, RuntimeError) as exc:
                    print(f"{core}: {exc}", file=sys.stderr)
                    failures.append(core)
        if failures:
            sys.exit(f"Failed measurements: {', '.join(failures)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clash-rs", type=Path, required=True)
    parser.add_argument("--mihomo", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("throughput-results.json"))
    parser.add_argument("--duration", type=int, default=5, help="seconds per iperf3 sample")
    parser.add_argument("--runs", type=int, default=3, help="samples per direction")
    parser.add_argument("--case", action="append", help="restrict a local run to this case (repeatable)")
    args = parser.parse_args()
    if args.duration < 1 or args.runs < 1:
        parser.error("duration and runs must be positive")
    run(args)
