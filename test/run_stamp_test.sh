#!/bin/sh
# Build and run test/test_stamp.cpp on the host with the real rweather/Crypto
# sources PlatformIO already downloaded (run any `pio run -e <board>` once first).
#   test/run_stamp_test.sh            fast checks
#   test/run_stamp_test.sh --search   also run one full 25-bit stamp search, timed
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
C=""
for d in "$ROOT"/.pio/libdeps/*/Crypto; do
    if [ -f "$d/SHA256.cpp" ]; then C="$d"; break; fi
done
if [ -z "$C" ]; then
    echo "rweather/Crypto not found under .pio/libdeps; run 'pio run -e wisblock_1w_transport' once." >&2
    exit 2
fi
OUT="${TMPDIR:-/tmp}/rattunnel_test_stamp"
${CXX:-c++} -std=c++17 -O2 -w -DNATIVE_TEST -I"$ROOT/include" -I"$C" \
    "$ROOT/test/test_stamp.cpp" \
    "$C/SHA256.cpp" "$C/SHA512.cpp" "$C/Hash.cpp" "$C/Crypto.cpp" \
    "$C/Ed25519.cpp" "$C/Curve25519.cpp" "$C/BigNumberUtil.cpp" \
    "$C/AES256.cpp" "$C/AESCommon.cpp" "$C/BlockCipher.cpp" \
    -o "$OUT"
exec "$OUT" "$@"
