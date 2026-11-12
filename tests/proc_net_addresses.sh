#!/bin/sh
# Requires a tree configured with --enable-ipv6.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
bx_probe "$build" -Wl,--wrap=fopen || bx_skip 'the linker does not support --wrap'
printf '%s\n' \
    '20010db8000000000000000000000001 02 40 00 80     eth0' \
    'fe80000000000000025056fffec00008 0a 40 20 80   vmnet8' \
    'this is not an address' > "$build/if_inet6"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    -ffunction-sections -fdata-sections -c "$src/source/commands.c" -o "$build/commands.o"
${CC:-cc} ${CFLAGS:-} -Wall -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    "$src/tests/proc_net_addresses.c" "$build/commands.o" \
    -Wl,--gc-sections -Wl,--wrap=fopen -o "$build/proc_net_addresses"
BX_TEST_IF_INET6="$build/if_inet6" bx_timeout 20 "$build/proc_net_addresses"
