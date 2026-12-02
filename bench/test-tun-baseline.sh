#!/usr/bin/env bash
set -euo pipefail

bench_dir=$(cd "$(dirname "$0")" && pwd)
export RUNNER_TEMP
RUNNER_TEMP=$(mktemp -d)
trap 'rm -rf "$RUNNER_TEMP"' EXIT
cd "$RUNNER_TEMP"
ln -s "$bench_dir" bench
export TUN_BENCHMARK_GIST_ID=abc GITHUB_REPOSITORY=example/clash-rs
export GITHUB_SERVER_URL=https://github.com
echo '{"tun":{"throughput_bps":2000000000,"bytes_transferred":1000,"duration_seconds":10}}' > benchmark-pr.json

curl() { return 22; }
gh() { return 19; }
export -f curl gh
bash bench/tun-baseline.sh compare
grep -Fq '2.00 Gbps' benchmark-comment.md
grep -Fq 'Master baseline Gist is unavailable' benchmark-comment.md
if grep -Fq 'Comparison with Baseline' benchmark-comment.md; then exit 1; fi

if bash bench/tun-baseline.sh publish; then
  echo "Expected a failed Gist fetch to stop publication" >&2
  exit 1
else
  [[ $? -eq 19 ]]
fi

jq --arg repo "$GITHUB_REPOSITORY" '
  .tun.throughput_bps = 1000000000
  | .source = {repository: $repo, ref: "refs/heads/master", sha: ("a" * 40), run_id: 7, run_number: 1}
  | {files: {"tun-benchmark.json": {content: tojson}}}
' benchmark-pr.json > gist.json
curl() { cat gist.json; }
bash bench/tun-baseline.sh compare
grep -Fq 'Comparison with Baseline (master)' benchmark-comment.md
grep -Fq '+100.0%' benchmark-comment.md
grep -Fq '/actions/runs/7' benchmark-comment.md
