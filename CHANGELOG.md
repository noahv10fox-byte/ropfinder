# Changelog

All notable changes to this project will be documented in this file.

## [1.5.0] - 2026-12-15

### Added
- `--pivots` keeps only stack-pivot gadgets: instructions that write
  `rsp`/`esp`/`sp` (for example `mov rsp, rax`, `pop rsp`, `xchg rsp, rax`,
  `add rsp, 8`, ARM `mov sp, r0`), plus `leave`, `enter`, and `ret imm`.
  It combines with `--only`, `--unique`, `--json`, `--csv` and `--count`.
  Output fields are unchanged.

### Fixed
- CI: `ruff` and `pytest-cov` are now dev dependencies, and the Ubuntu runner
  is pinned to `ubuntu-22.04` so Python 3.9 is available. The previous run
  failed because `ruff` was not installed and `ubuntu-latest` (26.04) has no
  Python 3.9.
