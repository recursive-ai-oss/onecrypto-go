#!/usr/bin/env bash
# fuzz.sh <minutes per target> <shard> <shards>: fuzzes every shards-th target
# of the module and its nested modules, four at a time, one core each. The list
# is made from the code. A target that ran fewer than 100 inputs counts as a
# failure.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $1 =~ ^[0-9]+$ ]] || { echo "minutes must be a number" >&2; exit 2; }
ROOT=$PWD MINUTES=$1 shard=$2 shards=$3
OUT=$(mktemp -d)
export ROOT MINUTES OUT

for module in . cmd/onecrypto hwkeys pdf; do
  (cd "$module" && grep -rE '^func Fuzz[A-Za-z0-9_]*\(' --include='*_test.go' . || true) |
    sed -E "s|^\./(.*/)?[^/]*_test\.go:func (Fuzz[A-Za-z0-9_]*).*|$module ./\1 \2|"
done | grep -vE '^\. \./(cmd/onecrypto|hwkeys|pdf|bench|interop)/' | sort -u >"$OUT/all"
awk -v s="$shard" -v n="$shards" 'NR % n == s % n' "$OUT/all" >"$OUT/list"
echo "$(wc -l <"$OUT/all") targets, $(wc -l <"$OUT/list") in this shard"

fuzz() { # module package target
  local log="$OUT/$3.$RANDOM.log" result=ok execs
  # Go shortens every new interesting input for up to a minute by default,
  # which leaves no time for fuzzing where one run is slow or the input large.
  (cd "$ROOT/$1" && go test -run '^$' -fuzz "^$3\$" -fuzztime "${MINUTES}m" -fuzzminimizetime 1s -parallel 1 -timeout 0 "$2") >"$log" 2>&1 || result=FAIL
  execs=$(grep -oE 'execs: [0-9]+' "$log" | tail -n 1 | grep -oE '[0-9]+' || true)
  if [ "$result" = ok ] && [ "${execs:-0}" -lt 100 ]; then result=TOO-FEW; fi
  echo "$result $1 $2 $3 execs=${execs:-0}" | tee -a "$OUT/summary"
  if [ "$result" != ok ]; then tail -n 60 "$log"; fi
}
export -f fuzz
xargs -P 4 -L 1 bash -c 'fuzz "$@"' _ <"$OUT/list"

# Inputs that failed, to be added as seeds.
git status --short --untracked-files=all | awk '/testdata\/fuzz\// { print $2 }' | while read -r f; do
  echo "== $f"; head -c 4000 "$f"
done
[ "$(grep -c '^ok' "$OUT/summary")" = "$(wc -l <"$OUT/list")" ]
