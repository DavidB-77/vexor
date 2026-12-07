#!/bin/bash -eu
# ClusterFuzzLite build: the five harnesses under fuzz/ as fuzz targets.
#
# Zig 0.15.2 cannot emit the full -fsanitize=fuzzer instrumentation a stock
# libFuzzer needs (see fuzz/README.md, "OSS-Fuzz readiness"). The targets here
# are therefore the repository's own fuzz drivers (fuzz/runner.zig), which link
# each harness's LLVMFuzzerTestOneInput and accept -max_total_time, -rss_limit_mb
# and a seed-corpus directory. They run a mutation loop without coverage
# feedback. Coverage-guided fuzzing needs a newer Zig; this script is the place
# to change when one is pinned.

cd "$SRC/vexor"
zig build fuzz -Dprod -Dpure_zig --release=safe -Dcpu=x86_64_v2

declare -A SEEDS=(
  [shred-parse]=shred_parse
  [entry-batch]=entry_batch
  [gossip-protocol]=gossip_protocol
  [tx-ingest]=tx_ingest
  [compute-budget]=compute_budget
)

for target in "${!SEEDS[@]}"; do
  cp "zig-out/bin/fuzz-${target}" "$OUT/fuzz-${target}"
  (cd "fuzz/seeds/${SEEDS[$target]}" && zip -q -r "$OUT/fuzz-${target}_seed_corpus.zip" .)
done
