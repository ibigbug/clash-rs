#!/usr/bin/env python3
"""Format throughput test JSON-lines results as grouped Markdown tables.

Usage:
    python3 bench/format_throughput.py results.json [--output comment.md]

Each line of results.json must be a JSON object with:
    core                – "clash-rs" or "mihomo" (legacy rows default to "clash-rs")
    label               – test name in "<protocol>-<transport>" format (e.g. "trojan-ws")
    upload_mbps         – upload throughput in Mbps (median across runs)
    download_mbps       – download throughput in Mbps (median across runs)
    upload_stdev_mbps   – upload stdev in Mbps (optional, 0 if absent)
    download_stdev_mbps – download stdev in Mbps (optional, 0 if absent)
    runs                – number of iterations (optional)
    duration_seconds    – iperf3 duration per direction
    total_bytes         – legacy fixed payload size in bytes
    netem               – netem description string if applicable (optional)

Output groups rows by protocol, with one table per outbound type.
Netem results (labels containing "-netem") are shown in a separate section.
"""

import argparse
import json
import sys
from collections import defaultdict
from itertools import groupby

# Display name and canonical sort order for each protocol prefix.
PROTOCOL_META = {
    "ss":          ("Shadowsocks", 0),
    "trojan":      ("Trojan",      1),
    "vmess":       ("VMess",       2),
    "vless":       ("VLESS",       3),
    "socks5":      ("SOCKS5",      4),
    "anytls":      ("AnyTLS",      5),
    "hysteria2":   ("Hysteria2",   6),
    "tuic":        ("TUIC",        7),
    "shadowquic":  ("ShadowQUIC",  8),
    "ssh":         ("SSH",         9),
}

# Canonical sort order for transport variants within each protocol group.
# Transports not listed here sort last (key 99), then alphabetically.
TRANSPORT_ORDER = {
    "tcp":          0,
    "tcp-tls":      1,
    "ws":           2,
    "ws-tls":       3,
    "h2":           4,
    "h2-tls":       5,
    "grpc":         6,
    "grpc-tls":     7,
    "plain":        8,
    "obfs-http":    9,
    "obfs-tls":    10,
    "v2ray-ws":    11,
    "v2ray-tls":   12,
    "salamander":  13,
    "over-stream": 14,
    "bbr":         15,
    "cubic":       16,
    "new_reno":    17,
    "password":    18,
    "ed25519":     19,
}


def split_label(label: str) -> tuple[str, str]:
    """Split 'proto-transport' into (proto, transport). Unknown protos kept as-is."""
    parts = label.split("-", 1)
    proto = parts[0]
    transport = parts[1] if len(parts) > 1 else "plain"
    return proto, transport


def normalize_transport(transport: str) -> str:
    """Strip suffixes that should not affect sort order (e.g. '-netem').
    Also map aliased variant names to their canonical TRANSPORT_ORDER key."""
    # Strip trailing -netem suffix so netem rows sort alongside their base transport
    base = transport.removesuffix("-netem")
    # socks5-auth / socks5-noauth → socks5 (no distinct transport, auth is a config detail)
    if base in ("auth", "noauth"):
        base = "socks5"
    return base


def is_netem(label: str) -> bool:
    return label.endswith("-netem") or "-netem-" in label


def fmt_mbps(value: float, stdev: float) -> str:
    if stdev > 0:
        return f"{value:.1f} ±{stdev:.1f}"
    return f"{value:.1f}"


def pair_results(rows):
    pairs = defaultdict(dict)
    for row in rows:
        workload = (("seconds", row["duration_seconds"]) if "duration_seconds" in row
                    else ("bytes", row["total_bytes"]))
        key = (row["label"], workload, row.get("runs", 1), row.get("netem"))
        core = row.get("core", "clash-rs")
        # Before core tagging, the harness divided bytes by 2**20 and
        # recorded Mibit/s in the *_mbps fields. Normalize those archives.
        if "core" not in row:
            row = {k: v * (2**20 / 1_000_000) if k.endswith("_mbps") else v
                   for k, v in row.items()}
        if core not in ("clash-rs", "mihomo") or core in pairs[key]:
            raise ValueError(f"Unexpected or duplicate core {core!r} for {key!r}")
        pairs[key][core] = row
    return pairs


def direction_cells(pair, direction, comparison):
    metric = f"{direction}_mbps"
    cores = ("clash-rs", "mihomo") if comparison else ("clash-rs",)
    cells = []
    for core in cores:
        row = pair.get(core)
        cells.append(fmt_mbps(row[metric], row.get(f"{direction}_stdev_mbps", 0))
                     if row else "—")
    if comparison:
        baseline = pair.get("mihomo", {}).get(metric, 0)
        ratio = "—"
        if "clash-rs" in pair and baseline > 0:
            ratio = f"{pair['clash-rs'][metric] / baseline:.2f}×"
        cells.append(ratio)
    return cells


def render_results(pairs, mihomo_version=None, clash_revision=None):
    comparison = mihomo_version is not None or any("mihomo" in pair for pair in pairs.values())
    lines = ["## 📊 Proxy Throughput Results", ""]
    header = ["Transport", "Per sample", "Runs"]
    if comparison:
        reference = f"Mihomo {mihomo_version}" if mihomo_version else "Mihomo"
        candidate = f"ClashRS `{clash_revision}`" if clash_revision else "ClashRS"
        lines += [
            f"**{candidate} vs {reference}** · Mbps, median ± sample standard deviation.",
            "Ratios are ClashRS / Mihomo. Above 1× means ClashRS was faster. "
            "A dash means no comparable measurement is available.", "",
        ]
        header += ["ClashRS Upload", "Mihomo Upload", "Upload Ratio",
                   "ClashRS Download", "Mihomo Download", "Download Ratio"]
    else:
        header += ["Upload Mbps (±σ)", "Download Mbps (±σ)"]

    if any(workload[0] == "seconds" for _, workload, _, _ in pairs):
        lines += ["iperf3 measures receiver throughput through one TCP tunnel stream per sample. "
                  "Download uses reverse mode.", ""]

    def sort_key(key):
        label, size, runs, netem = key
        proto, transport = split_label(label)
        return (is_netem(label) or bool(netem), PROTOCOL_META.get(proto, ("", 99))[1],
                proto, TRANSPORT_ORDER.get(normalize_transport(transport), 99),
                transport, size, runs, netem or "")

    if not pairs:
        lines.append("_No results recorded._")
    keys = sorted(pairs, key=sort_key)
    for impaired, section in groupby(keys, key=lambda k: is_netem(k[0]) or bool(k[3])):
        if impaired:
            lines += ["### Netem Tests (50 ms delay, 1% packet loss)", ""]
        for proto, variants in groupby(section, key=lambda k: split_label(k[0])[0]):
            title = PROTOCOL_META.get(proto, (proto.upper(), 99))[0]
            lines += [f"{'####' if impaired else '###'} {title}", "",
                      "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
            for key in variants:
                label, size, runs, _ = key
                _, transport = split_label(label)
                unit, amount = size
                workload = f"{amount:g} s" if unit == "seconds" else f"{amount / 2**20:g} MiB"
                cells = [f"`{transport}`", workload, str(runs)]
                cells += direction_cells(pairs[key], "upload", comparison)
                cells += direction_cells(pairs[key], "download", comparison)
                lines.append("| " + " | ".join(cells) + " |")
            lines.append("")
    if comparison and pairs:
        complete = sum(len(pair) == 2 for pair in pairs.values())
        lines.append(f"Paired results for {complete} of {len(pairs)} recorded variants.")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("results", help="JSON-lines result file")
    parser.add_argument("--output", "-o", help="Write markdown to this file (default: stdout)")
    parser.add_argument("--run-url", help="URL to the GitHub Actions workflow run")
    parser.add_argument("--env-json", help="JSON string with test environment info")
    parser.add_argument("--compare-mihomo", metavar="VERSION",
                        help="Show both cores even if one produced no measurements")
    parser.add_argument("--clash-revision", help="Git revision of the measured ClashRS checkout")
    args = parser.parse_args()

    rows = []
    invalid_json = False
    with open(args.results, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                invalid_json = True
                print(f"Warning: skipping invalid JSON line: {e}", file=sys.stderr)

    pairs = pair_results(rows)
    md = render_results(pairs, args.compare_mihomo, args.clash_revision)

    # Append environment info table if provided
    if args.env_json:
        try:
            env = json.loads(args.env_json)
            env_lines = ["", "### 🖥️ Test Environment", ""]
            env_lines += ["| | |", "|---|---|"]
            os_info = env.get("os", {})
            if os_info.get("system"):
                os_str = f"{os_info['system']} {os_info.get('release', '')}".strip()
                env_lines.append(f"| **OS** | {os_str} |")
                env_lines.append(f"| **Architecture** | {os_info.get('machine', 'unknown')} |")
            if env.get("kernel"):
                env_lines.append(f"| **Kernel** | {env['kernel']} |")
            if env.get("cpu"):
                env_lines.append(f"| **CPU** | {env['cpu']} |")
            if env.get("cpu_cores"):
                env_lines.append(f"| **CPU Cores** | {env['cpu_cores']} |")
            if env.get("memory_gb"):
                env_lines.append(f"| **Memory** | {env['memory_gb']} GB |")
            if env.get("docker"):
                env_lines.append(f"| **Docker** | {env['docker']} |")
            if env.get("rustc"):
                env_lines.append(f"| **Rust** | {env['rustc']} |")
            md = md.rstrip("\n") + "\n" + "\n".join(env_lines) + "\n"
        except (json.JSONDecodeError, KeyError):
            pass

    if args.run_url:
        md = md.rstrip("\n") + f"\n\n[📎 View full workflow run and download artifacts]({args.run_url})\n"

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"Written to {args.output}")
    else:
        print(md)
    if args.compare_mihomo and (invalid_json or not pairs or any(len(pair) != 2 for pair in pairs.values())):
        sys.exit("Incomplete throughput comparison. See the per-core logs.")


if __name__ == "__main__":
    main()
