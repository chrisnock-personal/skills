#!/usr/bin/env bash
# Squash-merge a GitHub pull request with a clean commit message.
#
#   clean_squash_merge.sh [options] OWNER/REPO NUMBER
#   clean_squash_merge.sh --filter < message.txt     (just clean a message)
#
# Gates on checks and draft state, retargets stacked PRs, removes AI-tool and bot
# credit lines from the squash message, merges, then verifies the merge commit.
# Needs: bash, gh (signed in), grep. Exit codes: 0 merged (or dry run ok),
# 1 refused or failed, 2 usage error, 4 merged but verification found a problem.
set -euo pipefail

AI_RE='claude|anthropic|openai|chatgpt|codex|copilot|cursor|opencode|aider|devin|gemini|\[bot\]'
DRY=0 AUTHOR="" KEEP_BRANCH=0 IGNORE_CHECKS=0 EXTRA=""

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; cat <<'EOF'
Options:
  --dry-run            show what would happen, change nothing
  --author-email EMAIL author email for the squash commit (e.g. a GitHub noreply address)
  --strip REGEX        also drop message lines matching REGEX (case-insensitive)
  --keep-branch        do not delete the head branch
  --ignore-checks      merge even if checks are failing or pending
EOF
}

clean_message() {
  # Drop AI/bot co-author trailers, session-id lines and "Generated with" footers;
  # squeeze repeated blank lines. Human co-authors and Signed-off-by stay.
  local extra=${1:-}
  grep -viE "^[[:space:]]*co-authored-by:.*($AI_RE)" \
    | grep -viE '^[[:space:]]*claude-session:' \
    | grep -viE "generated (with|by) .*($AI_RE)" \
    | { if [ -n "$extra" ]; then grep -viE -- "$extra"; else cat; fi; } \
    | cat -s || true
}

if [ "${1:-}" = "--filter" ]; then clean_message "${2:-}"; exit 0; fi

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

view() { gh pr view -R "$R" "$N" --json "$1" --jq "$2"; }
state=$(view state .state)
[ "$state" = OPEN ] || { echo "$R#$N is $state, not open" >&2; exit 1; }
[ "$(view isDraft .isDraft)" = false ] || { echo "$R#$N is a draft" >&2; exit 1; }
title=$(view title .title); head=$(view headRefName .headRefName); base=$(view baseRefName .baseRefName)

if [ "$IGNORE_CHECKS" = 0 ]; then
  rc=0; gh pr checks -R "$R" "$N" >/dev/null 2>&1 || rc=$?
  case $rc in
    0) echo "checks: all passed" ;;
    8) echo "checks still running on $R#$N; wait, or use --ignore-checks" >&2; exit 1 ;;
    *) if grep -qi 'no checks reported' <<<"$(gh pr checks -R "$R" "$N" 2>&1)"; then echo "checks: none configured"
       else echo "checks failing on $R#$N; fix them, or use --ignore-checks" >&2; exit 1; fi ;;
  esac
fi

body=$(gh pr view -R "$R" "$N" --json commits \
  --jq '.commits[] | .messageHeadline + "\n\n" + .messageBody + "\n"' | clean_message "$EXTRA")
subject="$title (#$N)"
deps=$(gh pr list -R "$R" --state open --base "$head" --json number --jq '.[].number')

if [ "$DRY" = 1 ]; then
  echo "DRY RUN: would squash-merge $R#$N into $base${AUTHOR:+ as $AUTHOR}"
  for d in $deps; do echo "would retarget stacked PR #$d from $head to $base"; done
  printf -- '--- commit message ---\n%s\n\n%s\n----------------------\n' "$subject" "$body"
  exit 0
fi

for d in $deps; do  # before the head branch is deleted, or GitHub closes them
  gh pr edit -R "$R" "$d" --base "$base" >/dev/null && echo "retargeted #$d to $base"
done
args=(--squash --subject "$subject" --body "$body")
[ -n "$AUTHOR" ] && args+=(--author-email "$AUTHOR")
[ "$KEEP_BRANCH" = 1 ] || args+=(--delete-branch)
gh pr merge -R "$R" "$N" "${args[@]}"

sha=$(view mergeCommit .mergeCommit.oid)
msg=$(gh api "repos/$R/commits/$sha" --jq .commit.message)
email=$(gh api "repos/$R/commits/$sha" --jq .commit.author.email)
bad=0
if [ -n "$AUTHOR" ] && [ "$email" != "$AUTHOR" ]; then echo "WARNING: merge commit author is $email, not $AUTHOR"; bad=1; fi
if [ "$(printf '%s\n' "$msg" | clean_message "$EXTRA")" != "$(printf '%s\n' "$msg" | cat -s)" ]; then
  echo "WARNING: merge commit message still has a credit line that should have been removed"; bad=1
fi
[ "$bad" = 0 ] && echo "merged $R#$N as ${sha:0:7}, message clean"
[ "$bad" = 0 ] || exit 4
