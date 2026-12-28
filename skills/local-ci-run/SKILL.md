---
name: local-ci-run
description: Run a repository's GitHub Actions workflow locally in podman or docker when Actions is down, out of minutes, billing-blocked, or too slow to wait for. Reads the workflow file, expands the matrix, starts each job's container image, runs its shell steps in a throwaway copy of the repo, and writes a Markdown pass/fail summary to paste into a pull request. Says plainly what it could not run (marketplace actions, secrets, services, Windows or macOS jobs) instead of reporting a false pass. Use when asked to run CI locally, check a PR without GitHub Actions, or test before pushing.
license: MIT
compatibility: Python 3.9+ and podman or docker on Linux (or a Linux VM). No other packages.
---

# Run CI locally

Run the jobs from `.github/workflows/*.yml` on this machine, in the same container images, and report honestly what passed, what failed and what was not covered.

## When to use

- "Actions is down / out of minutes / blocked by billing, can you run the tests?"
- "Run CI locally before I push"
- A PR needs test evidence and the hosted run is not available

## Steps

1. **Plan first.** It reads the workflow and shows each job, its image and how every step will be handled. Nothing runs.

   ```bash
   python3 scripts/local_ci.py plan --repo PATH/TO/REPO
   ```

   Add `--workflow .github/workflows/NAME.yml` when the repo has more than one workflow.

2. **Give an image to jobs that have none.** A job with `container:` uses that image. A job that uses `actions/setup-python`, `setup-node` or `setup-go` gets the matching official image (for example `python:3.12-slim`). Any other job on `ubuntu-latest` needs an image that has its tools:

   ```bash
   python3 scripts/local_ci.py plan --image shellcheck=docker.io/koalaman/shellcheck-alpine:stable
   ```

   `--image JOB=IMAGE` sets one job; `--image IMAGE` sets every job that still has none. Pick a small official image with the job's tools. Do not guess at a heavy "runner" image.

   GitHub's `ubuntu-latest` has far more tools preinstalled (git, iproute2, systemd, compilers, sudo) than a slim image. If a host job fails with "command not found" or a missing-tool error, that is a gap in the image, not a bug in the change: build a small image with the missing packages (`FROM python:3.13-slim` plus `apt-get install ...`) and pass it with `--image`, then say which image you used in the PR.

3. **Run it.**

   ```bash
   python3 scripts/local_ci.py run --repo PATH/TO/REPO --summary local-ci.md [--job ID] [--image ...]
   ```

   Each job gets a fresh container and a throwaway copy of the repo (your files are never changed; uncommitted changes are included and the summary says so). Steps run in order with GitHub's `bash -e` / `sh -e` behaviour. `-v` shows step output live; logs are saved either way.
   Step logs go to one folder the tool owns: `$XDG_CACHE_HOME/local-ci-logs` (default `~/.cache/local-ci-logs`), one `run-*` folder per run. At the start of each run, folders older than 30 days are deleted, and then the oldest are deleted while the total is over 200 MB. The current run, any run still in progress and the newest finished run are never deleted. Change the limits with `--log-days N` and `--log-max-mb N` (0 turns a limit off). A folder given with `--logs` is never touched.

   Useful options:

   - `--event push` (default `pull_request`) decides conditions such as `if: github.event_name != 'schedule'`. With `push`, `github.ref` comes from your local branch; with `pull_request` it is GitHub's merge ref, so conditions on it are reported, not guessed.
   - `--non-root` runs jobs without `container:` as user 1001 with a home folder, like GitHub's runner. Use it when tests behave differently as root (for example tests that expect to need `sudo`). If the image has `sudo`, the user gets passwordless sudo as on GitHub; if not, the summary says "no sudo in image".
   - `--workspace ro` mounts the repo read-only instead of copying it; `rw` mounts it writable (only when you want build output kept).

4. **Read the result** (also the exit code):

   | Result | Exit | Meaning |
   |---|---|---|
   | PASS | 0 | Every job ran and every step passed |
   | FAIL | 1 | A step failed. The summary shows its last lines; the full log path is printed |
   | INCOMPLETE / NOT RUN | 2 | Something could not run locally. Not a pass |
   | error | 3 | The workflow could not be read, or no podman/docker |

5. **Report it.** Paste the Markdown summary into the PR. Keep its last line ("Run locally in containers, not by GitHub Actions"). List anything under "Not covered locally" in your own words. If jobs ran as root, the summary says so; mention it when a failure could depend on it.

## Rules

- Never call a local run a GitHub Actions pass, and never call INCOMPLETE a pass.
- Never put secrets on the command line or into the workflow to make a skipped step run. Steps that need `${{ secrets.* }}` are reported, not run.
- Only run workflows from repositories you trust: steps are real shell commands with network access.
- Do not edit the workflow to make it pass locally. If a job cannot run here, say so.

## What it covers

| Workflow feature | Local handling |
|---|---|
| `run:` steps, `shell: bash / sh / python`, `working-directory`, `env` | Run as on GitHub |
| `strategy.matrix` with `include` / `exclude` | Expanded; each combination is its own job |
| `container:` (string or `image:`) | Used as the job image |
| `needs:` | Jobs run in dependency order; dependants of a failed job are NOT RUN |
| `if: success() / always() / failure()`, `continue-on-error` | Honoured; a job-level condition is decided after its `needs` run, and a job skipped by it counts as skipped, not incomplete |
| `if:` with `==`, `!=`, `!`, `&&`, `\|\|`, quoted text, `github.event_name`, `github.ref` / `github.ref_name` (with `--event push`, from the local branch), `github.head_ref` (pull_request), `runner.os`, `matrix.*`, `env.*` | Evaluated (comparisons ignore case, as on GitHub) |
| `actions/checkout` | Not needed: the workspace is the repo. Another `repository` or a `path` is reported |
| `actions/setup-python / node / go` | Replaced by the matching image; a second setup action is reported |
| `actions/cache`, `actions/upload-artifact` | Skipped (no effect on the result) |
| Other `uses:` actions, reusable workflows | Not run; reported |
| `${{ secrets.* }}`, `${{ github.event... }}` and other GitHub-only values | Not available; step or variable reported |
| Other `if:` expressions (`contains()`, `github.event.*`, numbers) | Not evaluated; job or step reported |
| Jobs without `container:` | Run as root with a pass-through `sudo`, or as user 1001 with `--non-root` |
| `services:` | Not started; reported (steps that need them will fail) |
| `timeout-minutes`, `continue-on-error: ${{ ... }}` | Not applied: a timeout is ignored and an expression is read as false; both are documented, not silently wrong |
| Windows and macOS runners | NOT RUN |

## Troubleshooting

- **Image will not start:** short names are expanded to `docker.io/library/...`; give the full name for other registries. Distroless images without `sleep` cannot be used.
- **Command not found in a host job:** the chosen image lacks the tool. Pick or build an image that has it rather than editing the workflow.
- **Tests fail only locally around permissions or `sudo`:** the job ran as root. Rerun with `--non-root` and an image that includes `sudo`.
- **Permission errors on SELinux hosts:** the script starts containers with `--security-opt label=disable` so no files are relabelled. Files that steps create in the temp copy are made deletable from inside the container before it is removed, so the copy is always cleaned up.
- **YAML error:** the built-in reader covers what workflow files use, but not anchors (`&`, `*`) or multi-line plain text. Quote or use `|` text, or run the commands by hand.
