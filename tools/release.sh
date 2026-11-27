#!/bin/bash
# Developer ID で署名・公証した ProtonPasskeys.app を作り、GitHub Releases に上げる。
#
#   tools/release.sh            # ビルド・公証・zip 作成まで
#   tools/release.sh --publish  # さらに v$(MARKETING_VERSION) の Release を作成
#
# 必要なもの: Xcode にサインインした Apple Developer アカウント（Developer ID 証明書を使える権限）、gh
# 署名と公証は Xcode のアカウントで行う（notarytool の認証情報は不要）。
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=build/release
ARCHIVE=$OUT/ProtonPasskeys.xcarchive
TEAM_ID=$(sed -n 's/^PP_TEAM_ID *= *//p' Config/Shared.xcconfig)
VERSION=$(sed -n 's/^MARKETING_VERSION *= *//p' Config/Shared.xcconfig)

rm -rf "$OUT"
mkdir -p "$OUT"
xcodegen generate

echo "==> archive"
xcodebuild -project ProtonPasskeys.xcodeproj -scheme ProtonPasskeys -configuration Release \
  -archivePath "$ARCHIVE" -derivedDataPath "$OUT/dd" -allowProvisioningUpdates archive -quiet

echo "==> upload for notarization"
cat > "$OUT/export.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>method</key><string>developer-id</string>
<key>signingStyle</key><string>automatic</string>
<key>teamID</key><string>$TEAM_ID</string>
<key>destination</key><string>upload</string>
</dict></plist>
EOF
xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportPath "$OUT/upload" \
  -exportOptionsPlist "$OUT/export.plist" -allowProvisioningUpdates

echo "==> wait for notarization"
for _ in $(seq 1 60); do
  if xcodebuild -exportNotarizedApp -archivePath "$ARCHIVE" -exportPath "$OUT/notarized" >"$OUT/notarized.log" 2>&1; then
    break
  fi
  sleep 30
done
APP=$OUT/notarized/ProtonPasskeys.app
[ -d "$APP" ] || { echo "公証が終わりませんでした: $OUT/notarized.log"; exit 1; }

echo "==> verify"
codesign --verify --deep --strict "$APP"
xcrun stapler validate "$APP"
spctl --assess --type execute "$APP"

ZIP=$OUT/ProtonPasskeys-$VERSION.zip
ditto -c -k --keepParent "$APP" "$ZIP"
shasum -a 256 "$ZIP" | tee "$ZIP.sha256"

if [ "${1:-}" = "--publish" ]; then
  echo "==> GitHub Release v$VERSION"
  gh release create "v$VERSION" "$ZIP" "$ZIP.sha256" --title "v$VERSION" --generate-notes
fi
