# Repository Guidelines

## Documentation Rule
Whenever changes are made to this repository, update the `## Update in This Commit` section in `HOW_IT_WORKS.md` with exhaustive, granular details covering every change made (exact files, functions, flags, config paths, regexes, edge cases, bug fixes, removed code, tests, CI, and doc updates), and keep the rest of `HOW_IT_WORKS.md` accurate if architecture or behavior changed.

## Core Constraints
- Permanent blocks in `/etc/siteblock/blocklist.txt` must always remain enforced 24/7, every day — never affected by timers, `--lock`, or `schedules.txt`.
- Run `./tests/test.sh` after editing scripts and verify all checks pass.
- Bump `SITEBLOCK_VERSION` (in both top-level `siteblock-install.sh` and the embedded CLI heredoc) whenever pushing a user-facing change to `main` so `sudo siteblock update` detects and applies it without `--force` (and verify parity via `./tests/test.sh`).
