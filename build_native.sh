#!/usr/bin/env bash
# 编译 App 里带的两份原生二进制：
#   src/k90_helper.c → app/assets/libk90helper.so
#   src/ksuload.c    → app/assets/ksuload.exe
# 用系统 clang-18 + NDK 的 sysroot / compiler-rt 编 bionic 静态 ELF
# （NDK 自带的 clang 若非本机架构，需自行换成可用的 clang；本机是 aarch64，用 /usr/lib/llvm-18/bin/clang）
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NDK="${NDK:-/opt/android-ndk-r27c}"
CC_BIN="${CC_BIN:-clang-18}"
API="${API:-33}"
LLVM="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
SR="$LLVM/sysroot"
CC="$CC_BIN --target=aarch64-linux-android$API --sysroot=$SR -static -O2 -s --rtlib=compiler-rt"

$CC -o "$HERE/app/assets/ksuload.exe" "$HERE/src/ksuload.c"
$CC -shared -fPIC -o "$HERE/app/assets/libk90helper.so" "$HERE/src/k90_helper.c"
ls -l "$HERE/app/assets/ksuload.exe" "$HERE/app/assets/libk90helper.so"
