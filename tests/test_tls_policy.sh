#!/bin/sh
# Requires ./configure --with-ssl. Exercises the real TLS context constructor.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/tls.c" -o "$build/tls.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" "$src/tests/test_tls_policy.c" \
    "$build/tls.o" -Wl,--gc-sections -lssl -lcrypto -o "$build/policy"
for version in TLSv1 TLSv1.3; do
    cat > "$build/openssl.cnf" <<CONF
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = policy
[policy]
MinProtocol = $version
CONF
    if [ "$version" = TLSv1.3 ]; then
        OPENSSL_CONF="$build/openssl.cnf" "$build/policy" strict
    else
        OPENSSL_CONF="$build/openssl.cnf" "$build/policy"
    fi
done
printf '%s\n' 'TLS minimum policy: PASS (old defaults raised; stricter defaults preserved)'
