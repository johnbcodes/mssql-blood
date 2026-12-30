#!/usr/bin/env bash
# Prints the folder with the AWS-LC that `mssql_tls.awslc` pins for this machine, for those who build C
# without Blood. Blood puts it there when it builds or tests, or with `blood pkg fetch`.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
case $(uname -s)-$(uname -m) in
Linux-x86_64) target=linux-x64 ;;
Linux-aarch64) target=linux-arm64 ;;
Darwin-arm64) target=macos-arm64 ;;
Darwin-x86_64) target=macos-x64 ;;
*) echo "There is no AWS-LC for this machine." >&2; exit 1 ;;
esac
sum=$(grep -A 2 "target: \"$target\"" pkg/mssql_tls/awslc/package.blood | sed -n 's/.*sha256: "\(.*\)".*/\1/p')
# Where Blood keeps it.
cache=${BLOOD_PKG_CACHE:-${BLOOD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/blood}/v1/pkgs}
folder=$cache/native/$sum
[ -n "$sum" ] && [ -e "$folder/include/openssl/ssl.h" ] || { echo "There is no AWS-LC in $folder. Run: blood test pkg/mssql_tls" >&2; exit 1; }
echo "$folder"
