#!/usr/bin/env bash
# 编译 app 域 UMH 漏洞链引擎（GPL-2.0-only）。
# 已按本仓库布局调整：输出到上层 engine/libexploit_umh.so（App 打包时直接打进 lib/arm64-v8a）。
# 用法：NDK=/path/to/android-ndk-r27c [CC_BIN=clang-18] engine/appdomain_umh/build.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
NDK="${NDK:-/opt/android-ndk-r27c}"
CC_BIN="${CC_BIN:-$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang}"
# 本机若是 aarch64 且 NDK 里的 clang 是 x86-64（跑不了），改用系统 clang-18：
#   CC_BIN="clang-18 --target=aarch64-linux-android35 --sysroot=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot --rtlib=compiler-rt"
SR="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
OUT="$DIR/../libexploit_umh.so"
case "$CC_BIN" in
  *--target*) CC="$CC_BIN" ;;
  *)          CC="$CC_BIN --target=aarch64-linux-android35 --sysroot=$SR --rtlib=compiler-rt" ;;
esac
$CC -O2 -DPHONE_SAFE -static -Wall \
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function -Wno-unused-variable \
  -Wno-unused-const-variable -Wno-unused-but-set-variable -pthread \
  -o "$OUT" "$DIR/uar_61821.c" "$DIR/profile.c"
ls -l "$OUT"; sha256sum "$OUT"
