#!/usr/bin/env bash
# Blood, but its tests look for memory errors and, on Linux, leaks. For Pathogen, which has no option for that.
set -euo pipefail
case ${1:-} in
test)
    # Blood refuses both at once, and a list runs nothing.
    for a in "$@"; do [ "$a" != --list ] || exec blood "$@"; done
    shift
    exec blood test --asan "$@"
    ;;
*) exec blood "$@" ;;
esac
