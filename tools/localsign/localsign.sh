#!/usr/bin/env bash
# localsign: a lasting code-signing identity per app, for this Mac only.
# (docs/specs/cli.md § Signing)
#
#   localsign.sh new APP                       create APP's certificate
#   localsign.sh sign APP PATH [codesign …]    sign PATH as APP
#   localsign.sh list                          APP, certificate SHA-1, expiry
#   localsign.sh unlock | lock                 open for a while | close now
#
# Keys live in their own keychain with its own password. Like ssh-agent with a
# lifetime, it opens when you sign (macOS asks; use `unlock` over SSH) and
# closes after LOCALSIGN_TTL seconds (default 300) or on sleep. While it is open,
# anything running as you can sign with it, again like ssh-agent. No certificate
# is trusted system-wide, and keys cannot be exported from the keychain.
set -euo pipefail

kc=${LOCALSIGN_KEYCHAIN:-$HOME/Library/Keychains/localsign.keychain-db}
ttl=${LOCALSIGN_TTL:-300}
prefix="localsign "
openssl=/usr/bin/openssl # LibreSSL: writes keys that `security` can read

die() { echo "localsign: $*" >&2; exit 1; }
usage() { sed -n '5,8s/^#   //p' "$0" >&2; exit 3; }

search_list() { security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//'; }
set_search_list() { # reads one keychain per line
  local a=() l
  while IFS= read -r l; do [ -n "$l" ] && a+=("$l"); done
  [ ${#a[@]} -gt 0 ] && security list-keychains -d user -s "${a[@]}"
}

list() { # "APP SHA1 EXPIRY", from certificates only: never needs the password
  [ -f "$kc" ] || return 0
  security find-certificate -a -Z -p "$kc" | awk -v o="$openssl" '
    /^SHA-1 hash:/ { sha = $3 }
    /BEGIN CERT/ { pem = ""; on = 1 }
    on { pem = pem $0 "\n" }
    /END CERT/ { on = 0; c = o " x509 -noout -subject -enddate"; printf "%s", "" ; print pem | c; close(c); print "sha=" sha; fflush() }' |
    sed -n -e "s/^subject=.*CN *= *${prefix}//p" -e 's/^notAfter=//p' -e 's/^sha=//p' |
    paste -d '\t' - - - | awk -F '\t' '{ printf "%-24s %s  until %s\n", $1, $3, $2 }'
}
sha_of() { list | awk -v a="$1" '$1 == a { print $2; exit }'; }

new() {
  local app=$1 tmp before
  [[ $app =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "app name: letters, digits, '.', '_' or '-'"
  [ -z "$(sha_of "$app")" ] || die "$app already has a certificate (see: $0 list)"
  if [ ! -f "$kc" ]; then
    echo "Choose a password for the signing keychain ($kc)."
    before=$(search_list)
    security create-keychain "$kc"
    set_search_list <<<"$before" # stay out of everyone else's lookups
  fi
  security set-keychain-settings -l -u -t "$ttl" "$kc" # lock on sleep and after ttl
  umask 077
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  cat >"$tmp/c.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
x509_extensions = leaf
[dn]
CN = $prefix$app
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF
  $openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -config "$tmp/c.cnf" -keyout "$tmp/key" -out "$tmp/pem" 2>/dev/null
  $openssl rsa -in "$tmp/key" -out "$tmp/rsa" 2>/dev/null
  # As a bare key, not PKCS#12: `security import` ignores -x (no export) for the latter.
  security import "$tmp/rsa" -f openssl -t priv -k "$kc" -x -T /usr/bin/codesign >/dev/null
  security import "$tmp/pem" -k "$kc" >/dev/null
  echo "created: $(list | grep "^$app ")"
}

sign() {
  local app=$1 path=$2 sha before rc=0
  shift 2
  sha=$(sha_of "$app")
  [ -n "$sha" ] || die "no certificate for $app: $0 new $app"
  [ -e "$path" ] || die "no such file: $path"
  # codesign only finds identities in the search list, so add ours just for this
  before=$(search_list)
  # shellcheck disable=SC2064
  trap "set_search_list <<<'${before//\'/\'\\\'\'}'" EXIT
  printf '%s\n%s\n' "$before" "$kc" | set_search_list
  codesign --force --options runtime --timestamp=none --sign "$sha" "$@" "$path" || rc=$?
  [ $rc -eq 0 ] || die "codesign failed (keychain locked? try: $0 unlock)"
  codesign --verify --strict "$path"
  echo "signed $path as $app"
}

case "${1:-}" in
new) [ $# -eq 2 ] || usage; new "$2" ;;
sign) [ $# -ge 3 ] || usage; shift; sign "$@" ;;
list) [ $# -eq 1 ] || usage; list ;;
unlock) [ -f "$kc" ] || die "no signing keychain yet"; security unlock-keychain "$kc" ;;
lock) [ -f "$kc" ] || die "no signing keychain yet"; security lock-keychain "$kc"; echo "locked" ;;
*) usage ;;
esac
