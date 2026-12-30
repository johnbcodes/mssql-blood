#!/usr/bin/env bash
# Looks for memory errors, leaks and undefined behaviour, above all in the C code of
# `mssql_tls.awslc` and `mssql_crypto.awslc`. Allow a minute or two.
#
# Leaks are found only on Linux. LeakSanitizer does not see what threads hold on macOS, and so reports
# memory that AWS-LC and Blood still use.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Tests with random input run only in Blood's interpreter, where sanitizers see nothing, so files that
# have some are left out: tds, and the mock's sessions.
tests=(pkg/mssql_tls pkg/mssql_crypto pkg/mssql pkg/mssql_mock/{network,script,server}_tests.blood)

errors="Memory errors and leaks"
if [ "$(uname -s)" = Darwin ]; then
    errors="Memory errors, but not leaks"
fi

work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

# check NAME OPTION: the last line of a good run, or all of a bad one.
check() {
    if blood test "$2" --timeout 180 "${tests[@]}" >"$work/log$2" 2>&1; then echo "$1: $(tail -n 1 "$work/log$2")"; return; fi
    cat "$work/log$2"
    echo "$1: FAILED, see above"
    return 1
}
failed=0
check "$errors (AddressSanitizer)" --asan & asan=$!
check "Undefined behaviour in C (UBSan)" --ubsan & ubsan=$!
wait "$asan" || failed=1
wait "$ubsan" || failed=1

constant() { cat pkg/mssql_{tls,crypto}/awslc/*_tests.blood | sed -n "s/^priv const $1: str = \"\(.*\)\"\$/\1/p" | head -n 1; }
{ constant LEAF; constant MIDDLE; } | sed 's/\\n/\n/g' >"$work/chain.pem"
constant LEAF_KEY | sed 's/\\n/\n/g' >"$work/key.pem"
constant ROOT | sed 's/\\n/\n/g' >"$work/root.pem"
constant RSA | sed 's/\\n/\n/g' >"$work/rsa.pem"
constant PFX | base64 -d >"$work/leaf.pfx"
der() { constant "$1" | sed 's/\\n/\n/g' | grep -v -e ----- | base64 -d; }
der ROOT >"$work/root.der"
der CERT >"$work/other.der"
awslc=$(dev/awslc.sh)
"${CC:-cc}" -g -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined -I"$awslc/include" \
    dev/awslc-memory.c pkg/mssql_crypto/awslc/crypto_shim.c -o "$work/awslc-memory" -L"$awslc/lib" -lanomaly_awslc_ssl -lanomaly_awslc_crypto -lpthread
"$work/awslc-memory" "$work" hello || failed=1

cores=$(getconf _NPROCESSORS_ONLN)
jobs=${JOBS:-$(( cores / 2 > 0 ? cores / 2 : 1 ))} pids=()
for ((i = 0; i < jobs; i++)); do
    (for kind in pem pfx der rsa; do "$work/awslc-memory" "$work" "$kind" "$jobs" "$i" || exit 1; done) >"$work/count-$i" &
    pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || failed=1; done
echo "Running out of memory at every allocation: $(cat "$work"/count-* | awk '{ n += $1 } END { print n + 0 }') tried"
[ "$failed" = 0 ] || { echo "FAILED, see above"; exit 1; }
