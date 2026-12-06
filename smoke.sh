#!/usr/bin/env bash

set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# The batch entry point discovers targets, continues after individual failures,
# and writes batch.json. Forwarded options can override the default tag.
exec python3 "$script_dir/cmss_bench.py" rebuild all --tag zsq "$@"
