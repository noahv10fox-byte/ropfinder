# Changelog

All notable changes to this project will be documented in this file.

## [1.6.0] - 2026-12-15

### Added
- `--max-bytes N` keeps only gadgets whose machine code is at most `N` bytes.
  This complements `--depth`, which counts instructions: a gadget can have few
  instructions and still be long. Values below 1 are rejected. It combines
  with `--only`, `--exclude`, `--badbytes`, `--range`, `--nosys`, `--pivots`,
  `--unique`, `--offset`, `--limit`, `--stats`, `--count`, `--json` and `--csv`.
  Output fields are unchanged.
- GitHub Actions release workflow for `v*` tags: checks the tag against
  `pyproject.toml`, builds the wheel and sdist, and uploads both to the release.

### Changed
- Formatted the repository with `ruff format`, clearing old files that failed
  `ruff format --check .`.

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
