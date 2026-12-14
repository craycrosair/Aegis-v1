#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
# Coverage-guided fuzzing of aegis-scope. Local only.
#   rustup toolchain install nightly && cargo +nightly install cargo-fuzz
#   scripts/fuzz-scope.sh [seconds, default 120]
set -euo pipefail

cd "$(dirname "$(dirname "$(readlink -f "$0")")")"
mkdir -p fuzz/corpus/scope
cargo +nightly fuzz run scope fuzz/corpus/scope fuzz/seeds -- \
  -max_total_time="${1:-120}" -max_len=600 -print_final_stats=1
