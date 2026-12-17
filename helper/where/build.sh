#!/usr/bin/env bash
# Build and install netcheck-where, the helper that holds the Location permission.
#   helper/where/build.sh                      ad-hoc signed: for this Mac only
#   SIGN_ID="Developer ID Application: …" …    signed with your identity
#   DEST=dir …                                 install somewhere else
# An ad-hoc signature changes with every build, so macOS asks again after a rebuild.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dest=${DEST:-$HOME/.config/netcheck/libexec}
app=$dest/netcheck-where.app

mkdir -p "$dest"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cat >"$app/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>local.netcheck.where</string>
  <key>CFBundleName</key><string>netcheck-where</string>
  <key>CFBundleExecutable</key><string>netcheck-where</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>LSUIElement</key><true/>
  <key>NSLocationUsageDescription</key><string>netcheck where reports this Mac's location, so you can attach it to a network you name.</string>
  <key>NSLocationWhenInUseUsageDescription</key><string>netcheck where reports this Mac's location, so you can attach it to a network you name.</string>
</dict>
</plist>
EOF
swiftc -O -o "$app/Contents/MacOS/netcheck-where" "$here/main.swift"
codesign --force --options runtime --entitlements "$here/where.entitlements" --sign "${SIGN_ID:--}" "$app"
codesign --verify --strict "$app"

# `open` makes the app, not the terminal, the one asking for Location.
cat >"$dest/netcheck-where" <<'EOF'
#!/usr/bin/env bash
# usage: netcheck where [--json] [--status] [--timeout SECONDS]
set -u
app=$(cd "$(dirname "$0")" && pwd)/netcheck-where.app
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
open -W -n -g "$app" --args --out "$tmp/out" "$@" || exit 1
[ -s "$tmp/out" ] || { echo "netcheck-where: the helper app gave no answer" >&2; exit 1; }
cat "$tmp/out"
exit "$(cat "$tmp/out.code" 2>/dev/null || echo 1)"
EOF
chmod 755 "$dest/netcheck-where"
echo "installed $dest/netcheck-where (first use of 'netcheck where' asks for Location; --status never asks)"
echo "note: once allowed, any program running as you can ask it for your location; revoke in Privacy & Security > Location Services"
