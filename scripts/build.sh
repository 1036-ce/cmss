#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
make release -j"$(nproc)"
