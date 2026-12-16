---
name: clean-squash-merge
description: Squash-merge a GitHub pull request safely with a clean commit message. Refuses drafts and failing or pending checks, merges only the commit that was checked, retargets stacked pull requests before the branch is deleted, removes AI-tool and bot co-author trailers, session-id lines and "Generated with" footers from the squash message, sets the commit author email if asked, then checks the merge commit really came out clean. Use when asked to merge a PR, land a stack of PRs, or keep AI credit lines out of a repo's history.
license: MIT
compatibility: bash, grep and the GitHub CLI (gh) signed in with permission to merge in the repository.
---

# Clean squash merge

Merge a pull request as one tidy commit, without leaving AI or bot credit lines in the history, and without breaking PRs stacked on top of it.

## When to use

- "Merge PR 42", "land this", "squash and merge"
- A repo owner wants no `Co-authored-by: <AI tool>` trailers or "Generated with ..." footers in history
- Merging the bottom PR of a stack (PR B targets PR A's branch)

## Before merging

1. **Make sure the PR is meant to be merged.** It has been reviewed and approved by whoever the owner says reviews it, and it is not a draft. If you were only asked to review, do not merge.
2. **Read the dry run.** It shows the exact commit message and any stacked PRs that will be retargeted.

```bash
bash scripts/clean_squash_merge.sh --dry-run OWNER/REPO 42
```

3. Check the message reads well. The squash message is built from every commit's headline and body, so fix-up commits ("fix typo") show up. If the message needs rewording, edit the PR title or ask the owner; the subject becomes `PR title (#42)`.

## Merge

```bash
bash scripts/clean_squash_merge.sh OWNER/REPO 42
bash scripts/clean_squash_merge.sh --author-email 12345+user@users.noreply.github.com OWNER/REPO 42
```

| Option | Effect |
|---|---|
| `--dry-run` | Show what would happen; change nothing |
| `--author-email EMAIL` | Author email on the squash commit. A GitHub noreply address keeps a personal email out of history |
| `--strip REGEX` | Also drop message lines matching REGEX (case-insensitive) |
| `--keep-branch` | Keep the head branch (deleted by default) |
| `--ignore-checks` | Merge with failing, pending or not-yet-started checks. Only when the owner says so |

| Exit code | Meaning |
|---|---|
| 0 | Merged and verified, or dry run done |
| 1 | Refused (closed, draft, checks failing or pending) or the merge failed |
| 2 | Usage error |
| 4 | Merged, but the commit author or message did not come out as intended, or a stacked PR could not be retargeted (the branch is then kept) |

What it does, in order:

1. Refuses closed or draft PRs, and PRs whose checks are failing or still running. If no checks are reported but the repo has workflows, it refuses too: right after a push they may not have started yet.
2. Notes the PR's head commit. The merge is pinned to it (`--match-head-commit`), so a push after the checks cannot slip in.
3. Builds the message from the PR's commits and removes:
   - `Co-authored-by:` lines whose `<address>` belongs to an AI tool or bot: any `[bot]@users.noreply.github.com`, `noreply@anthropic.com`, `noreply@opencode.ai`, Copilot, `cursoragent@cursor.com`, `noreply@aider.chat`
   - `Claude-Session:` lines
   - footer lines like "Generated with Claude Code" (the tool name right after "Generated with/by")
   - Only the address counts, so a human co-author called Claude or Devin, or at a domain like `precursor.io`, is kept. `Signed-off-by:` lines are kept.
4. Squash-merges with subject `PR title (#N)`, keeping the branch for now. If GitHub refuses, nothing else has changed.
5. Retargets open PRs based on this PR's branch onto its base, then deletes the branch. GitHub closes stacked PRs when their base branch is deleted, so the order matters. If a retarget fails, the branch is kept and the script names the PRs to fix by hand. For a PR from a fork both steps are skipped.
6. Reads the merge commit back from GitHub and checks the author email and message.

To clean a message without merging (for a commit you are about to make):

```bash
bash scripts/clean_squash_merge.sh --filter < message.txt
```

## Commits you make yourself

Keep the history clean at the source too: set the author per commit instead of changing global git config.

```bash
git -c user.name="Owner Name" -c user.email="12345+user@users.noreply.github.com" commit -m "..."
```

Do not add AI co-author trailers or "Generated with" footers if the owner does not want them.

## After merging

- Report the merge commit (short SHA), any retargeted PRs, and any warning.
- If exit code 4: say exactly what is wrong. Do not try to fix it by rewriting history or force-pushing to the default branch. That is the owner's decision.
- For a stack, merge the next PR only after its checks re-run against the new base.

## Limits

- Lines already in the default branch's history are not touched. This only affects new merges.
- The address list covers common tools. Use `--strip` for anything else the owner wants removed, for example `--strip '<.*@example-ai\.dev>'`.
- A repo with workflows that never run on pull requests will always show "no checks reported". Use `--ignore-checks` there once the owner agrees.
- `--author-email` and `--match-head-commit` need a gh version whose `gh pr merge --help` lists them.
- Merge queues and repos that only allow merge commits or rebase need a different approach. The script stops if GitHub refuses the squash.
