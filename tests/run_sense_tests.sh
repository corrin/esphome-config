#!/usr/bin/env bash
set -euo pipefail
# All tools and dependencies are already cached locally; no network access.
root_dir="$(cd "$(dirname "$0")/.." && pwd)"
mbed_dir=/home/corrin/.cache/esphome/idf/frameworks/5.5.6/components/mbedtls/mbedtls
cmake_bin=/home/corrin/.cache/esphome/idf/tools/cmake/3.30.2/bin/cmake
test_build=/tmp/sense-mbedtls
"$cmake_bin" -S "$mbed_dir" -B "$test_build" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF > /tmp/sense-mbedtls.log 2>&1
"$cmake_bin" --build "$test_build" --target mbedcrypto -j4 >> /tmp/sense-mbedtls.log 2>&1
cd "$root_dir"
flags=(-std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer)
crypto=(-I"$mbed_dir/include" "$test_build/library/libmbedcrypto.a" -lpthread)
g++ "${flags[@]}" tests/sense_protocol_test.cpp -o /tmp/sense_protocol_test
/tmp/sense_protocol_test
g++ "${flags[@]}" tests/sense_session_test.cpp "${crypto[@]}" -o /tmp/sense_session_test
/tmp/sense_session_test
g++ "${flags[@]}" -DUSE_API_NOISE -DUSE_API_NOISE_PSK_FROM_YAML -Itests/stubs tests/sense_component_test.cpp components/schlage_sense/schlage_sense.cpp "${crypto[@]}" -o /tmp/sense_component_test
/tmp/sense_component_test
g++ "${flags[@]}" tests/sense_history_test.cpp -o /tmp/sense_history_test
/tmp/sense_history_test > /tmp/sense-history-test.log
g++ "${flags[@]}" tests/sense_owner_pair_test.cpp "${crypto[@]}" -o /tmp/sense_owner_pair_test
/tmp/sense_owner_pair_test
g++ "${flags[@]}" tests/sense_access_test.cpp -o /tmp/sense_access_test
/tmp/sense_access_test
g++ "${flags[@]}" -DUSE_API_NOISE -DUSE_API_NOISE_PSK_FROM_YAML -Itests/stubs tests/sense_pair_component_test.cpp components/schlage_sense/schlage_sense.cpp "${crypto[@]}" -o /tmp/sense_pair_component_test
/tmp/sense_pair_component_test
g++ "${flags[@]}" -DUSE_API_NOISE -DUSE_API_NOISE_PSK_FROM_YAML -Itests/stubs tests/sense_access_component_test.cpp components/schlage_sense/schlage_sense.cpp "${crypto[@]}" -o /tmp/sense_access_component_test
/tmp/sense_access_component_test
printf '%s\n' 'PASS: protocol, owner session/crypto, mocked BLE/NVS component, durable history, P224 owner pairing, access planner, board pairing state, and guarded access operation suites'
