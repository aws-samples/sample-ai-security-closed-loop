#!/usr/bin/env bash
# Offline unit tests (no AWS access): tests/run.sh
set -u
cd "$(dirname "$0")/unit"
rc=0; total=0; failed=0
for t in test_*.py; do
  out=$(python3 -B "$t" 2>&1); r=$?
  n=$(grep -c '^OK   ' <<<"$out"); f=$(grep -c '^FAIL ' <<<"$out")
  total=$((total + n + f)); failed=$((failed + f))
  if [ $r -ne 0 ] || [ "$f" -gt 0 ]; then rc=1; echo "✗ $t"; grep -E '^FAIL |Traceback|Error' <<<"$out" | head -20; else echo "✓ $t ($n)"; fi
done
echo "total $total checks, $failed failed"
exit $rc
