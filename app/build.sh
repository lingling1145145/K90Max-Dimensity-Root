#!/usr/bin/env bash
# K90 Max 天玑 Root APK 打包（aapt2 + javac + d8 + zipalign + apksigner，不用 Gradle）
# 用法：app/build.sh <版本号，如 1.00>
# 可用环境变量：ANDROID_JAR  BUILD_TOOLS  AAPT2  ZIPALIGN  KS  KS_PASS  KEY_PASS  OUT_DIR
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"

ANDROID_JAR="${ANDROID_JAR:-/opt/android-sdk/platforms/android-37.0/android.jar}"
BUILD_TOOLS="${BUILD_TOOLS:-/opt/android-sdk/build-tools/36.0.0}"
AAPT2="${AAPT2:-/usr/bin/aapt2}"
ZIPALIGN="${ZIPALIGN:-/usr/bin/zipalign}"
KS="${KS:?请设置签名证书路径 KS}"
KS_PASS="${KS_PASS:-android}"
KEY_PASS="${KEY_PASS:-android}"
KEY_ALIAS="${KEY_ALIAS:-release}"
OUT_DIR="${OUT_DIR:-$REPO/dist}"
# 引擎二进制：默认用仓库里带的本机版；也可以用 UMH=/path/to/libexploit_umh.so 覆盖
UMH="${UMH:-$REPO/engine/libexploit_umh.so}"

VER="${1:-1.00}"
# versionName=$VER，versionCode=VER*100（1.00 → 100）
VCODE="$(python3 -c 'import sys; print(int(round(float(sys.argv[1])*100)))' "$VER")"
FINAL="$OUT_DIR/K90Max天玑Root-${VER}.apk"

for f in "$ANDROID_JAR" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/apksigner" "$AAPT2" "$KS" "$UMH" \
         "$ROOT/assets/ksuload.exe" "$ROOT/assets/ksu.ko" "$ROOT/assets/libk90helper.so" \
         "$REPO/params/uar_profile-k90max.json"; do
  [ -e "$f" ] || { echo "缺少：$f"; exit 1; }
done

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/classes" "$TMP/assets" "$TMP/lib/arm64-v8a"

echo "[1/5] 备料"
cp "$REPO/params/uar_profile-k90max.json" "$TMP/assets/uar_profile.json"
cp "$UMH" "$TMP/lib/arm64-v8a/libexploit_umh.so"
cp "$ROOT/assets/libk90helper.so" "$TMP/lib/arm64-v8a/"
cp "$ROOT/assets/ksuload.exe" "$ROOT/assets/ksu.ko" "$TMP/assets/"

echo "[2/5] javac"
javac -source 8 -target 8 -encoding UTF-8 -nowarn -cp "$ANDROID_JAR" -d "$TMP/classes" \
  $(find "$ROOT/src" -name '*.java')

echo "[3/5] d8"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 33 --output "$TMP" \
  $(find "$TMP/classes" -name '*.class')

echo "[4/5] aapt2"
"$AAPT2" compile --dir "$ROOT/res" -o "$TMP/res.zip"
sed -e "s/android:versionCode=\"[0-9]*\"/android:versionCode=\"$VCODE\"/" \
    -e "s/android:versionName=\"[^\"]*\"/android:versionName=\"$VER\"/" \
    "$ROOT/AndroidManifest.xml" > "$TMP/AndroidManifest.xml"
grep -o 'android:versionCode="[0-9]*"\|android:versionName="[^"]*"' "$TMP/AndroidManifest.xml"
"$AAPT2" link -o "$TMP/base.apk" -I "$ANDROID_JAR" \
  --manifest "$TMP/AndroidManifest.xml" -A "$TMP/assets" \
  --min-sdk-version 33 --target-sdk-version 34 "$TMP/res.zip"
python3 - "$TMP" <<'EOF'
import sys, zipfile, os
tmp = sys.argv[1]
apk = os.path.join(tmp, "base.apk")
entries = [(os.path.join(tmp, "classes.dex"), "classes.dex")]
for f in ("libexploit_umh.so", "libk90helper.so"):
    entries.append((os.path.join(tmp, "lib/arm64-v8a", f), "lib/arm64-v8a/" + f))
with zipfile.ZipFile(apk, "a", zipfile.ZIP_DEFLATED) as z:
    for src, name in entries:
        z.write(src, name)
print("added:", [n for _, n in entries])
EOF
"$ZIPALIGN" -p -f 4 "$TMP/base.apk" "$TMP/aligned.apk"

echo "[5/5] 签名"
OUT="$TMP/signed.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$KS" --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "pass:$KS_PASS" --key-pass "pass:$KEY_PASS" \
  --min-sdk-version 33 --v4-signing-enabled false \
  --out "$OUT" "$TMP/aligned.apk"
"$BUILD_TOOLS/apksigner" verify "$OUT" || { echo "签名校验失败"; exit 1; }
"$ZIPALIGN" -c -p 4 "$OUT" && echo "zipalign OK"

mkdir -p "$OUT_DIR"
cp "$OUT" "$FINAL.tmp" && mv "$FINAL.tmp" "$FINAL"
sync "$FINAL"
"$BUILD_TOOLS/apksigner" verify "$FINAL" || { echo "落盘后校验失败"; exit 1; }
ls -la "$FINAL"; sha256sum "$FINAL"
