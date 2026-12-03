# Project scripts

Build binaries with `make release`; use `target/release/` in PATH and `target/release/lib/afl` as AFL_PATH. Build scripts resolve the project from their own location. Run legacy Live555 bootstrap scripts from the repository root because their external checkout location is based on the working directory. `run_cmss.sh` retains the legacy shared-port example; for isolated multi-instance execution use `make e2e`.
