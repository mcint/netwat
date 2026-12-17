#!/usr/bin/env bash
# Build and install netcheck-where, the helper that holds the Location permission.
#   tools/localsign/localsign.sh new netcheck-where   once: an identity that survives rebuilds
#   helper/where/build.sh                             signed with it, if it exists
#   SIGN_ID="Developer ID Application: …" …           or with another identity
#   OPEN_FOR=SECONDS …                                how long one Touch ID stays good (default 300; 0: every time)
#   CONFIRM=0 …                                       no Touch ID sign-off at all
#   DEST=dir …                                        install somewhere else
# With neither identity the signature is ad hoc: it changes with every build, so
# macOS asks for the permission again after a rebuild.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dest=${DEST:-$HOME/.config/netcheck/libexec}
app=$dest/netcheck-where.app

mkdir -p "$dest"
pkill -f "^$app/Contents/MacOS/netcheck-where" 2>/dev/null || true # a helper still running is the old build
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
flags=()
[ "${CONFIRM:-1}" = 0 ] && flags=(-D NO_CONFIRM)
cat >"$app/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>BUNDLE_ID_HERE</string>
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
open_for=${OPEN_FOR:-300}
case $open_for in '' | *[!0-9]*) echo "OPEN_FOR must be a number of seconds" >&2; exit 3 ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "let openFor: Double = $open_for" >"$tmp/settings.swift"
swiftc -O ${flags[@]+"${flags[@]}"} -o "$app/Contents/MacOS/netcheck-where" "$here/main.swift" "$tmp/settings.swift"
/usr/bin/plutil -replace CFBundleIdentifier -string "${BUNDLE_ID:-local.netcheck.where}" "$app/Contents/Info.plist"
localsign=$here/../../tools/localsign/localsign.sh
if [ -z "${SIGN_ID:-}" ] && "$localsign" list | grep -q '^netcheck-where '; then
  "$localsign" sign netcheck-where "$app" --entitlements "$here/where.entitlements"
else
  codesign --force --options runtime --entitlements "$here/where.entitlements" --sign "${SIGN_ID:--}" "$app"
  codesign --verify --strict "$app"
fi

# `open` makes the app, not the terminal, the one asking for Location.
cat >"$dest/netcheck-where" <<'EOF'
#!/usr/bin/env bash
# usage: netcheck where [--json] [--status] [--timeout SECONDS]
set -u
app=$(cd "$(dirname "$0")" && pwd)/netcheck-where.app
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT # also withdraws the request, if interrupted
trap 'exit 130' INT TERM
req=$tmp/request
printf '%s\n' "$@" >"$req"
n=0
until err=$(open -g -a "$app" "$req" 2>&1); do # the helper may be quitting just now
  n=$((n + 1))
  [ $n -gt 20 ] && { echo "netcheck-where: $err" >&2; exit 1; }
  sleep 0.2
done
n=0
while [ ! -s "$req.code" ]; do # written last, so the answer is complete
  n=$((n + 1))
  [ $n -gt 950 ] && { echo "netcheck-where: the helper app gave no answer" >&2; exit 1; }
  # it quit while the request was on its way: send it again
  [ $((n % 30)) -eq 0 ] && ! pgrep -qf "$app/Contents/MacOS/" && open -g -a "$app" "$req" 2>/dev/null
  sleep 0.1
done
cat "$req.out"
exit "$(cat "$req.code")"
EOF
chmod 755 "$dest/netcheck-where"
echo "installed $dest/netcheck-where (first use of 'netcheck where' asks for Location; --status never asks)"
if [ ${#flags[@]} -gt 0 ]; then
  echo "note: once allowed, any program running as you can ask it for your location without sign-off"
fi
