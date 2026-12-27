#!/usr/bin/env bash
# Squash-merge a GitHub pull request with a clean commit message.
#
#   clean_squash_merge.sh [options] OWNER/REPO NUMBER
#   clean_squash_merge.sh --filter < message.txt     (just clean a message)
#
# Gates on checks and draft state, removes AI-tool and bot credit lines from the
# squash message, merges the checked head commit, retargets stacked PRs, deletes
# the head branch, then verifies the merge commit.
# Needs: bash, gh (signed in), grep. Exit codes: 0 merged (or dry run ok),
# 1 refused or failed, 2 usage error, 4 merged but verification found a problem.
set -euo pipefail

# Co-author addresses of AI tools and bots. Matched on the <address> only, so a
# human called Claude or Devin, or at a domain like precursor.io, is kept.
AI_ADDR='[^>]*\[bot\]@users\.noreply\.github\.com|noreply@anthropic\.com|noreply@opencode\.ai'
AI_ADDR+='|([0-9]+\+)?copilot@(users\.noreply\.)?github\.com|cursoragent@cursor\.com|noreply@aider\.chat'
AI_ADDR+='|[^>]*@openbot\.local'
# Tool names in a "Generated with ..." footer line.
AI_TOOL='claude|anthropic|openai|opencode|codex|copilot|cursor|aider|chatgpt|gemini|devin|openbot'
DRY=0 AUTHOR="" KEEP_BRANCH=0 IGNORE_CHECKS=0 EXTRA=""

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; cat <<'EOF'
Options:
  --dry-run            show what would happen, change nothing
  --author-email EMAIL author email for the squash commit (e.g. a GitHub noreply address)
  --strip REGEX        also drop message lines matching REGEX (case-insensitive)
  --keep-branch        do not delete the head branch
  --ignore-checks      merge even if checks are failing, pending or not started
EOF
}

clean_message() {
  # Drop AI/bot co-author trailers, session-id lines and "Generated with <tool>"
  # footers; squeeze repeated blank lines. Human co-authors and Signed-off-by stay.
  local extra=${1:-}
  grep -viE "^[[:space:]]*co-authored-by:.*<($AI_ADDR)>[[:space:]]*\$" \
    | grep -viE '^[[:space:]]*claude-session:' \
    | grep -viE "^[[:space:]]*([^[:space:]]+[[:space:]]+)?generated (with|by) \\[?($AI_TOOL)([^[:alnum:]]|\$)" \
    | { if [ -n "$extra" ]; then grep -viE -- "$extra"; else cat; fi; } \
    | cat -s || true
}

# An invalid --strip regex makes grep fail; clean_message() must not then return an
# empty message, so check the pattern before anything is read or merged.
check_strip() {
  local rc=0
  [ -n "$1" ] || return 0
  printf '' | grep -E -- "$1" >/dev/null 2>&1 || rc=$?
  if [ "$rc" -gt 1 ]; then echo "invalid --strip regex: $1" >&2; exit 2; fi
}

if [ "${1:-}" = "--filter" ]; then check_strip "${2:-}"; clean_message "${2:-}"; exit 0; fi

while [ $# -gt 0 ]; do
  case $1 in
    --dry-run) DRY=1 ;;
    --author-email) AUTHOR=${2:?--author-email needs a value}; shift ;;
    --strip) EXTRA=${2:?--strip needs a value}; shift ;;
    --keep-branch) KEEP_BRANCH=1 ;;
    --ignore-checks) IGNORE_CHECKS=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
[ $# -eq 2 ] || { usage >&2; exit 2; }
R=$1 N=$2
[[ $R == */* && $N =~ ^[0-9]+$ ]] || { echo "expected OWNER/REPO NUMBER" >&2; exit 2; }
check_strip "$EXTRA"

IFS=$'\t' read -r state draft head base oid cross < <(gh pr view -R "$R" "$N" \
  --json state,isDraft,headRefName,baseRefName,headRefOid,isCrossRepository \
  --jq '[.state, .isDraft, .headRefName, .baseRefName, .headRefOid, .isCrossRepository] | @tsv') \
  || { echo "could not read $R#$N" >&2; exit 1; }
title=$(gh pr view -R "$R" "$N" --json title --jq .title)  # read raw: @tsv escapes backslashes
[ "$state" = OPEN ] || { echo "$R#$N is $state, not open" >&2; exit 1; }
[ "$draft" = false ] || { echo "$R#$N is a draft" >&2; exit 1; }

if [ "$IGNORE_CHECKS" = 0 ]; then
  rc=0; out=$(gh pr checks -R "$R" "$N" 2>&1) || rc=$?
  case $rc in
    0) echo "checks: all passed" ;;
    8) echo "checks still running on $R#$N; wait, or use --ignore-checks" >&2; exit 1 ;;
    *) if grep -qi 'no checks reported' <<<"$out"; then
         wf=$(gh api "repos/$R/actions/workflows" --jq .total_count)
         if [ "$wf" != 0 ]; then
           echo "no checks reported yet on $R#$N, but the repo has $wf workflow(s);" \
                "wait for them to start, or use --ignore-checks" >&2
           exit 1
         fi
         echo "checks: none configured"
       else echo "checks failing on $R#$N; fix them, or use --ignore-checks" >&2; exit 1; fi ;;
  esac
fi

body=$(gh pr view -R "$R" "$N" --json commits \
  --jq '.commits[] | .messageHeadline + "\n\n" + .messageBody + "\n"' | clean_message "$EXTRA")
subject="$title (#$N)"
deps=""  # stacked PRs; a fork's branch name says nothing about branches in this repo
[ "$cross" = true ] || deps=$(gh pr list -R "$R" --state open --base "$head" --json number --jq '.[].number')

if [ "$DRY" = 1 ]; then
  echo "DRY RUN: would squash-merge $R#$N (head ${oid:0:7}) into $base${AUTHOR:+ as $AUTHOR}"
  for d in $deps; do echo "would retarget stacked PR #$d from $head to $base"; done
  printf -- '--- commit message ---\n%s\n\n%s\n----------------------\n' "$subject" "$body"
  exit 0
fi

# Merge only the commit that was checked. The branch stays until stacked PRs are
# retargeted, so a refused merge changes nothing.
args=(--squash --subject "$subject" --body "$body" --match-head-commit "$oid")
[ -n "$AUTHOR" ] && args+=(--author-email "$AUTHOR")
gh pr merge -R "$R" "$N" "${args[@]}"
# A repo with a merge queue accepts the request but only queues the PR. Deleting
# the head branch then would close the PR, so keep everything until it is merged.
merged_state=$(gh pr view -R "$R" "$N" --json state --jq .state)
if [ "$merged_state" != MERGED ]; then
  echo "$R#$N is queued, not merged yet (state $merged_state): branch $head kept, nothing else changed." \
       "Re-run this script with the same PR once it has merged to delete the branch."
  exit 0
fi
bad=0 stuck=""
for d in $deps; do
  if gh pr edit -R "$R" "$d" --base "$base" >/dev/null; then echo "retargeted #$d to $base"
  else stuck+=" #$d"; fi
done
if [ -n "$stuck" ]; then  # deleting the branch now would close them
  echo "WARNING: could not retarget stacked PR(s)$stuck onto $base, so branch $head was kept." \
       "Retarget them, then delete the branch."
  bad=1
elif [ "$KEEP_BRANCH" = 0 ] && [ "$cross" != true ]; then
  if gh api -X DELETE "repos/$R/git/refs/heads/$head" >/dev/null 2>&1; then echo "deleted branch $head"
  else echo "branch $head not deleted (already gone, or protected)"; fi
fi

sha=$(gh pr view -R "$R" "$N" --json mergeCommit --jq .mergeCommit.oid)
msg=$(gh api "repos/$R/commits/$sha" --jq .commit.message)
email=$(gh api "repos/$R/commits/$sha" --jq .commit.author.email)
if [ -n "$AUTHOR" ] && [ "$email" != "$AUTHOR" ]; then echo "WARNING: merge commit author is $email, not $AUTHOR"; bad=1; fi
if [ "$(printf '%s\n' "$msg" | clean_message "$EXTRA")" != "$(printf '%s\n' "$msg" | cat -s)" ]; then
  echo "WARNING: merge commit message still has a credit line that should have been removed"; bad=1
fi
[ "$bad" = 0 ] && echo "merged $R#$N as ${sha:0:7}, message clean"
[ "$bad" = 0 ] || echo "merged $R#$N as ${sha:0:7}, with the warning(s) above"
[ "$bad" = 0 ] || exit 4
