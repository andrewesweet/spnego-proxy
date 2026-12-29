#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
workflow="${script_dir}/../workflows/auto-tag.yml"

if [ "$(grep -c -- '# --- gating decision' "${workflow}")" -ne 1 ] ||
   [ "$(grep -c -- '# --- end gating decision' "${workflow}")" -ne 1 ]; then
  echo "FAIL: gating decision markers not found exactly once in ${workflow}"
  exit 1
fi

# shellcheck disable=SC2154
# shellcheck disable=SC2034
eval "$(awk '
  /^ *# --- gating decision/ {on = 1; next}
  /^ *# --- end gating decision/ {on = 0}
  on {print}
' "${workflow}")"

command -v decide >/dev/null || { echo "FAIL: decide() did not extract"; exit 1; }

recorded_all_success() {
  cat <<'EOF'
[
  {"id": 42167209597, "run_attempt": 1, "name": "Auto Tag", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "failure", "event": "workflow_run", "created_at": "2026-11-06T05:14:13Z"},
  {"id": 42167031277, "run_attempt": 1, "name": "Lint Workflows", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"},
  {"id": 42167031250, "run_attempt": 1, "name": "golangci-lint", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"},
  {"id": 42167031229, "run_attempt": 1, "name": "Build and Test", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"},
  {"id": 42167031683, "run_attempt": 1, "name": "Release", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "failure", "event": "push", "created_at": "2026-11-06T05:11:53Z"},
  {"id": 42167031213, "run_attempt": 1, "name": "govulncheck", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"},
  {"id": 42167031202, "run_attempt": 1, "name": "Lint Markdown", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"},
  {"id": 42167031195, "run_attempt": 1, "name": "CodeQL", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "success", "event": "push", "created_at": "2026-11-06T05:11:52Z"}
]
EOF
}

derive() {
  recorded_all_success | jq -c "${1}"
}

TRIGGER_RUN=$(derive '.[] | select(.name == "Lint Workflows")')
export TRIGGER_RUN

expect() {
  local scenario="$1" input="$2" want="$3" got
  got=$(decide <<<"${input}")
  if [ "${got}" = "${want}" ]; then
    echo "ok   ${scenario}"
  else
    echo "FAIL ${scenario}"
    echo "  want: ${want}"
    echo "  got:  ${got}"
    exit 1
  fi
}

expect "all required succeeded -> tag" \
  "$(recorded_all_success)" \
  "tag|all required workflows succeeded"

expect "golangci-lint still in progress -> clean skip" \
  "$(derive 'map(if .name == "golangci-lint" then .status = "in_progress" | .conclusion = null else . end)')" \
  "skip|golangci-lint"

expect "govulncheck queued -> clean skip" \
  "$(derive 'map(if .name == "govulncheck" then .status = "queued" | .conclusion = null else . end)')" \
  "skip|govulncheck"

expect "Lint Markdown absent -> clean skip" \
  "$(derive 'map(select(.name != "Lint Markdown"))')" \
  "skip|Lint Markdown"

expect "two pending -> skip names both" \
  "$(derive 'map(if .name == "golangci-lint" then .status = "in_progress" | .conclusion = null elif .name == "govulncheck" then .status = "queued" | .conclusion = null else . end)')" \
  "skip|golangci-lint, govulncheck"

expect "govulncheck failed -> no tag" \
  "$(derive 'map(if .name == "govulncheck" then .conclusion = "failure" else . end)')" \
  "no-tag|govulncheck"

expect "Build and Test cancelled -> no tag" \
  "$(derive 'map(if .name == "Build and Test" then .conclusion = "cancelled" else . end)')" \
  "no-tag|Build and Test"

expect "CodeQL failed -> no tag" \
  "$(derive 'map(if .name == "CodeQL" then .conclusion = "failure" else . end)')" \
  "no-tag|CodeQL"
expect "CodeQL still running -> tag" \
  "$(derive 'map(if .name == "CodeQL" then .status = "in_progress" | .conclusion = null else . end)')" \
  "tag|all required workflows succeeded"
expect "CodeQL absent -> tag" \
  "$(derive 'map(select(.name != "CodeQL"))')" \
  "tag|all required workflows succeeded"

expect "golangci-lint re-run in progress -> skip" \
  "$(derive 'map(if .name == "golangci-lint" then .run_attempt = 2 | .status = "in_progress" | .conclusion = null else . end)')" \
  "skip|golangci-lint"
expect "golangci-lint re-run success -> tag" \
  "$(derive 'map(if .name == "golangci-lint" then .run_attempt = 2 else . end)')" \
  "tag|all required workflows succeeded"
expect "an older push failure after a newer success does not regress the state -> tag" \
  "$(derive '. + [{"id": 42167031190, "run_attempt": 1, "name": "golangci-lint", "head_branch": "master", "head_sha": "52034ab2f35bd04a7b91f1a044284a234399c688", "status": "completed", "conclusion": "failure", "event": "push"}]')" \
  "tag|all required workflows succeeded"

rerun_success=$(derive '.[] | select(.name == "golangci-lint") | .run_attempt = 2')
rerun_failure=$(jq -c '.conclusion = "failure"' <<<"${rerun_success}")
stale_failure=$(derive 'map(if .name == "golangci-lint" then .conclusion = "failure" else . end)')
stale_success=$(recorded_all_success)
current_success=$(derive 'map(if .name == "golangci-lint" then .run_attempt = 2 else . end)')
current_failure=$(jq -c 'map(if .name == "golangci-lint" then .conclusion = "failure" else . end)' <<<"${current_success}")

TRIGGER_RUN="${rerun_success}" expect "stale failure -> retry" "${stale_failure}" "skip|golangci-lint"
TRIGGER_RUN="${rerun_success}" FINAL=1 expect "stale failure -> event success at budget exhaustion" \
  "${stale_failure}" "tag|all required workflows succeeded"
TRIGGER_RUN="${rerun_failure}" expect "stale success -> retry" "${stale_success}" "skip|golangci-lint"
TRIGGER_RUN="${rerun_failure}" FINAL=1 expect "stale success -> event failure at budget exhaustion" \
  "${stale_success}" "no-tag|golangci-lint"

for event_conclusion in success failure; do
  trigger_event=$(jq -c --arg conclusion "${event_conclusion}" '.conclusion = $conclusion' <<<"${rerun_success}")
  if [ "${event_conclusion}" = success ]; then
    final_decision="tag|all required workflows succeeded"
    conflicting="${current_failure}"
  else
    final_decision="no-tag|golangci-lint"
    conflicting="${current_success}"
  fi
  for lag in missing different-id older-attempt pending conflicting-conclusion; do
    case "${lag}" in
      missing) input=$(jq -c 'map(select(.name != "golangci-lint"))' <<<"${current_success}") ;;
      different-id) input=$(jq -c 'map(if .name == "golangci-lint" then .id -= 1 else . end)' <<<"${current_success}") ;;
      older-attempt) input="${stale_success}" ;;
      pending) input=$(jq -c 'map(if .name == "golangci-lint" then .status = "in_progress" | .conclusion = null else . end)' <<<"${current_success}") ;;
      conflicting-conclusion) input="${conflicting}" ;;
    esac
    TRIGGER_RUN="${trigger_event}" expect "${lag} -> retry event ${event_conclusion}" "${input}" "skip|golangci-lint"
    TRIGGER_RUN="${trigger_event}" FINAL=1 expect "${lag} -> event ${event_conclusion} at budget exhaustion" \
      "${input}" "${final_decision}"
  done
done

TRIGGER_RUN=$(jq -c '.event = "pull_request"' <<<"${rerun_success}") FINAL=1 \
  expect "pull request event cannot replace push failure" "${stale_failure}" "no-tag|golangci-lint"
TRIGGER_RUN=$(jq -c '.head_branch = "feature"' <<<"${rerun_success}") FINAL=1 \
  expect "non-master event cannot replace master failure" "${stale_failure}" "no-tag|golangci-lint"

TRIGGER_RUN="${rerun_success}" FINAL=1 expect "newer attempt pending supersedes event -> skip" \
  "$(jq -c 'map(if .name == "golangci-lint" then .run_attempt = 3 | .status = "in_progress" | .conclusion = null else . end)' <<<"${current_success}")" \
  "skip|golangci-lint"
TRIGGER_RUN="${rerun_success}" FINAL=1 expect "newer attempt failure supersedes event -> no tag" \
  "$(jq -c 'map(if .name == "golangci-lint" then .run_attempt = 3 else . end)' <<<"${current_failure}")" \
  "no-tag|golangci-lint"

recorded_all_success | ruby "${script_dir}/test-auto-tag-workflow.rb" "${workflow}"

loop_block="$(awk '
  /^ *# --- gating loop/ {on = 1; next}
  /^ *# --- end gating loop/ {on = 0}
  on {print}
' "${workflow}")"
[ -n "${loop_block}" ] || { echo "FAIL: gating loop block did not extract"; exit 1; }

gh_log="$(mktemp)"
trap 'rm -f "${gh_log}"' EXIT
gh_responses=()
gh() {
  local idx
  idx=$(wc -l < "${gh_log}")
  if [ "${idx}" -ge "${#gh_responses[@]}" ]; then
    idx=$((${#gh_responses[@]} - 1))
  fi
  printf '%s\n' "${gh_responses[${idx}]}"
  echo served >> "${gh_log}"
}
sleep() {
  sleep_calls=$((sleep_calls + 1))
  if [ "${1}" != "30" ]; then
    echo "FAIL: re-query delay is ${1}s, want 30s"
    exit 1
  fi
}
# shellcheck disable=SC2034  # consumed by the extracted gating-loop block
REPOSITORY=andrewesweet/spnego-proxy
# shellcheck disable=SC2034  # consumed by the extracted gating-loop block
SHA=52034ab2f35bd04a7b91f1a044284a234399c688
pending_runs="$(derive 'map(if .name == "golangci-lint" then .status = "in_progress" | .conclusion = null else . end)')"

# gh api --paginate --slurp emits an array of page documents.
page() {
  jq -cn --argjson runs "$1" '[{workflow_runs: $runs}]'
}

expect_loop() {
  local scenario="$1" want_decision="$2" want_gh="$3" want_sleep="$4" gh_served
  : > "${gh_log}"
  sleep_calls=0
  eval "${loop_block}"
  gh_served=$(wc -l < "${gh_log}")
  # shellcheck disable=SC2154
  if [ "${decision}" = "${want_decision}" ] && [ "${gh_served}" = "${want_gh}" ] &&
    [ "${sleep_calls}" = "${want_sleep}" ]; then
    echo "ok   ${scenario}"
  else
    echo "FAIL ${scenario}"
    echo "  decision:    want ${want_decision}, got ${decision}"
    echo "  gh calls:    want ${want_gh}, got ${gh_served}"
    echo "  sleep calls: want ${want_sleep}, got ${sleep_calls}"
    exit 1
  fi
}

gh_responses=()
gh_responses+=("$(page "${pending_runs}")")
gh_responses+=("$(page "$(recorded_all_success)")")
expect_loop "API lag on final completion -> re-query then tag" \
  "tag|all required workflows succeeded" 2 1

gh_responses=()
gh_responses+=("$(page "${pending_runs}")")
expect_loop "persistent pending -> clean skip after bounded re-queries" \
  "skip|golangci-lint" 3 2

gh_responses=()
gh_responses+=("$(page "$(recorded_all_success)")")
expect_loop "no lag -> single fetch, no re-query" \
  "tag|all required workflows succeeded" 1 0

gh_responses=("$(page "${stale_failure}")" "$(page "${current_success}")")
TRIGGER_RUN="${rerun_success}" expect_loop "stale failure on same ID -> retry then tag" \
  "tag|all required workflows succeeded" 2 1

gh_responses=("$(page "${stale_failure}")")
TRIGGER_RUN="${rerun_success}" expect_loop "persistent stale failure -> event success after bounded retries" \
  "tag|all required workflows succeeded" 3 2

gh_responses=("$(page "${stale_success}")" "$(page "${current_failure}")")
TRIGGER_RUN="${rerun_failure}" expect_loop "stale success on same ID -> retry then no tag" \
  "no-tag|golangci-lint" 2 1

gh_responses=("$(page "${stale_success}")")
TRIGGER_RUN="${rerun_failure}" expect_loop "persistent stale success -> event failure after bounded retries" \
  "no-tag|golangci-lint" 3 2

echo "all gate tests passed"
