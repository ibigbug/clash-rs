#!/usr/bin/env bash
set -euo pipefail

mode=${1:?expected compare or publish}
baseline="$RUNNER_TEMP/tun-master.json"
filename=tun-benchmark.json

report_current_only() {
  python3 bench/compare_results.py --current benchmark-pr.json --output benchmark-comment.md
  printf '\n\n%s\n' "$1" >> benchmark-comment.md
}

if [[ $mode == compare && -z ${TUN_BENCHMARK_GIST_ID:-} ]]; then
  report_current_only "Master baseline Gist is not configured."
  exit 0
fi
if [[ ! ${TUN_BENCHMARK_GIST_ID:-} =~ ^[0-9a-f]+$ ]]; then
  echo "Set TUN_BENCHMARK_GIST_ID to the benchmark Gist ID." >&2
  exit 1
fi
endpoint="gists/$TUN_BENCHMARK_GIST_ID"
gist="$RUNNER_TEMP/tun-gist.json"
if [[ $mode == compare ]]; then
  if ! curl --fail --silent --show-error --retry 3 "https://api.github.com/$endpoint" > "$gist"; then
    report_current_only "Master baseline Gist is unavailable."
    exit 0
  fi
else
  gh api "$endpoint" > "$gist"
fi
jq -er --arg file "$filename" '
  .files[$file] | if . == null then "{}"
  elif .truncated then error("truncated baseline") else .content end
' "$gist" > "$baseline"

if ! jq -e --arg repo "$GITHUB_REPOSITORY" '
  . == {} or ((.tun.throughput_bps | type == "number" and . > 0)
    and .source.repository == $repo and .source.ref == "refs/heads/master"
    and (.source.sha | test("^[0-9a-f]{40}$"))
    and (.source.run_id | type == "number")
    and (.source.run_number | type == "number"))
' "$baseline" >/dev/null; then
  echo "Invalid master benchmark in the configured Gist." >&2
  exit 1
fi

case "$mode" in
  compare)
    args=(--current benchmark-pr.json --output benchmark-comment.md)
    if jq -e '.source' "$baseline" >/dev/null; then
      args+=(--baseline "$baseline")
      read -r sha run_id < <(jq -r '[.source.sha, .source.run_id] | @tsv' "$baseline")
      repo_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
      source_note="Baseline: [master@${sha:0:8}]($repo_url/commit/$sha) ([run $run_id]($repo_url/actions/runs/$run_id))."
    else
      source_note="No master benchmark has been published yet."
    fi
    python3 bench/compare_results.py "${args[@]}"
    printf '\n\n%s\n' "$source_note" >> benchmark-comment.md
    ;;
  publish)
    [[ $GITHUB_REF == refs/heads/master ]]
    [[ $GITHUB_EVENT_NAME == push || $GITHUB_EVENT_NAME == workflow_dispatch ]]
    jq -e '.tun.throughput_bps | type == "number" and . > 0' benchmark-pr.json >/dev/null
    if jq -e --argjson run "$GITHUB_RUN_NUMBER" '.source.run_number > $run' "$baseline" >/dev/null; then
      echo "A newer master run has already published a baseline."
      exit 0
    fi
    jq --arg file "$filename" --arg repo "$GITHUB_REPOSITORY" --arg sha "$GITHUB_SHA" \
      --arg ref "$GITHUB_REF" --argjson run "$GITHUB_RUN_ID" --argjson number "$GITHUB_RUN_NUMBER" \
      '.source = {repository: $repo, ref: $ref, sha: $sha, run_id: $run, run_number: $number}
       | {files: {($file): {content: tojson}}}' benchmark-pr.json \
      | gh api --method PATCH "$endpoint" --input - --silent
    ;;
  *) echo "Expected compare or publish." >&2; exit 2 ;;
esac
