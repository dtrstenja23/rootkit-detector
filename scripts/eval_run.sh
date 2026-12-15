#!/usr/bin/env bash
# sudo ./scripts/eval_run.sh <oznaka> [rkd scan opcije]  ->  results/<oznaka>/
set -u

label=${1:?uporaba: sudo ./scripts/eval_run.sh <clean|diamorphine|vlastiti_rootkit|...> [rkd opcije]}
shift

cd "$(dirname "$0")/.." || exit 2
[ -x ./rkd ] || { echo "nema ./rkd - prvo pokreni make" >&2; exit 2; }

out="results/$label"
mkdir -p "$out"

integ=()
[ -f rkd-baseline.txt ] && integ=(--integrity rkd-baseline.txt)

{ echo "# uname -a"; uname -a; echo "# date -u"; date -u; echo "# lsmod"; lsmod; } \
    > "$out/system.txt" 2>&1

./rkd scan "${integ[@]}" --ext --logdir "$out/logs" --json "$out/rkd.json" \
    --label "$label" "$@" | tee "$out/rkd.txt"
rc=${PIPESTATUS[0]}

echo
echo "rezultati: $out  (izlazni kod rkd: $rc - 0 = bez ALERT, 1 = ima ALERT)"
exit "$rc"
