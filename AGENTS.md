# Repository Guidelines

## Documentation Rule
Whenever changes are made to this repository, update the `## Update in This Commit` section in `HOW_IT_WORKS.md` with clear details describing what was updated (and keep the rest of `HOW_IT_WORKS.md` accurate if architecture or behavior changed).

## Core Constraints
- Permanent blocks in `/etc/siteblock/blocklist.txt` must always remain enforced 24/7, every day — never affected by timers, `--lock`, or `schedules.txt`.
- Run `./tests/test.sh` after editing scripts and verify all checks pass.
