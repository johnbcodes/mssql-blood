#!/usr/bin/env bash
# Blood, but its tests look for memory errors and, on Linux, leaks. For Pathogen, which has no option for that.
set -euo pipefail
case ${1:-} in
test) shift; exec blood test --asan "$@" ;;
*) exec blood "$@" ;;
esac
