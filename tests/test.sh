#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT

awk '/^cat > "\$ENFORCER" <<'\''ENFORCER_EOF'\''$/{f=1;next} /^ENFORCER_EOF$/{f=0;next} f' \
  "$REPO_ROOT/siteblock-install.sh" > "$TMPD/enforce.sh"
awk '/^cat > "\$CLI" <<'\''CLI_EOF'\''$/{f=1;next} /^CLI_EOF$/{f=0;next} f' \
  "$REPO_ROOT/siteblock-install.sh" > "$TMPD/cli.sh"

echo "=== Syntax checks ==="
bash -n "$REPO_ROOT/siteblock-install.sh"
bash -n "$REPO_ROOT/siteblock-timed-upgrade.sh"
bash -n "$REPO_ROOT/tests/test.sh"
bash -n "$TMPD/enforce.sh"
bash -n "$TMPD/cli.sh"
echo "bash -n OK"

if command -v shellcheck >/dev/null 2>&1; then
  echo "=== shellcheck ==="
  # SC1090: dynamic source of /etc/siteblock/siteblock.conf
  # SC2059: ANSI color codes in printf format strings
  shellcheck -S warning -e SC1090,SC2059 \
    "$REPO_ROOT/siteblock-install.sh" \
    "$REPO_ROOT/siteblock-timed-upgrade.sh" \
    "$REPO_ROOT/tests/test.sh" \
    "$TMPD/enforce.sh" \
    "$TMPD/cli.sh"
  echo "shellcheck OK"
else
  echo "shellcheck not installed — skipping"
fi

echo "=== Installer smoke tests ==="
bash "$REPO_ROOT/siteblock-install.sh" --help | grep -q -- "--refresh-doh"
bash "$REPO_ROOT/siteblock-install.sh" --help | grep -q -- "--refresh-browsers"
bash "$REPO_ROOT/siteblock-install.sh" --version | grep -qE '^siteblock installer v[0-9]+\.[0-9]+\.[0-9]+$'
! bash "$REPO_ROOT/siteblock-install.sh" -- -bad >/dev/null 2>&1
! bash "$REPO_ROOT/siteblock-timed-upgrade.sh" --unknown >/dev/null 2>&1

inst_ver=$(sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$REPO_ROOT/siteblock-install.sh" | head -n 1)
cli_ver=$(sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$TMPD/cli.sh" | head -n 1)
inst_url=$(sed -n 's/^INSTALL_URL="\([^"]*\)"$/\1/p' "$REPO_ROOT/siteblock-install.sh" | head -n 1)
cli_url=$(sed -n 's/^UPDATE_URL="\([^"]*\)"$/\1/p' "$TMPD/cli.sh" | head -n 1)
[[ -n $inst_ver && $inst_ver == "$cli_ver" ]]
[[ -n $inst_url && $inst_url == "$cli_url" ]]

# Verify broad browser policy paths are wired in installer
for path in \
  /etc/firefox/policies/policies.json \
  /etc/librewolf/policies/policies.json \
  /etc/zen/policies/policies.json \
  /etc/floorp/policies/policies.json \
  /etc/waterfox/policies/policies.json \
  /etc/mullvad-browser/policies/policies.json \
  /etc/icecat/policies/policies.json \
  /etc/opt/chrome/policies/managed \
  /etc/chromium/policies/managed \
  /etc/chromium-browser/policies/managed \
  /etc/brave/policies/managed \
  /etc/opt/edge/policies/managed/siteblock.json \
  /etc/vivaldi/policies/managed/siteblock.json \
  /etc/opt/chrome_for_testing/policies/managed/siteblock.json \
  /etc/opt/yandex/browser/policies/managed/siteblock.json \
  /var/snap/chromium/current/policies/managed/siteblock.json \
  /var/snap/brave/current/policies/managed/siteblock.json \
  Extension.siteblock \
  Policy.siteblock; do
  grep -qF "$path" "$REPO_ROOT/siteblock-install.sh" || { echo "MISSING browser path: $path" >&2; exit 1; }
done

# Test merge_policy_json & apply_firefox_policy (Firefox, forks with seed, Chromium, temp staging)
{
  awk '/^merge_policy_json\(\)/,/^}/' "$REPO_ROOT/siteblock-install.sh"
  awk '/^apply_firefox_policy\(\)/,/^}/' "$REPO_ROOT/siteblock-install.sh"
} > "$TMPD/merge.sh"
bash -c '
set -euo pipefail
ok() { :; }
warn() { :; }
source "$1"
ff="$2/policies.json"
printf '\''{"policies":{"DisableTelemetry":true,"CustomKey":"keep"}}\n'\'' > "$ff"
merge_policy_json "$ff" firefox
python3 - "$ff" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["policies"]["DisableTelemetry"] is True
assert d["policies"]["CustomKey"] == "keep"
assert d["policies"]["DNSOverHTTPS"] == {"Enabled": False, "Locked": True}
assert d["policies"]["DisableEncryptedClientHello"] is True
PY

# Seeding a fork policy preserves distro distribution/policies.json when target is absent
seed="$2/dist_policies.json"
fork_target="$2/fork/policies/policies.json"
printf '\''{"policies":{"ExtensionSettings":{"ublock":{"installation_mode":"force_installed"}},"DisableAppUpdate":true}}\n'\'' > "$seed"
apply_firefox_policy "$fork_target" "$2/missing_policies.json" "$seed"
python3 - "$fork_target" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["policies"]["DisableAppUpdate"] is True
assert d["policies"]["ExtensionSettings"]["ublock"]["installation_mode"] == "force_installed"
assert d["policies"]["DNSOverHTTPS"] == {"Enabled": False, "Locked": True}
assert d["policies"]["DisableEncryptedClientHello"] is True
PY

# Existing target takes precedence over seed file
printf '\''{"policies":{"UserCustom":1}}\n'\'' > "$fork_target"
apply_firefox_policy "$fork_target" "$seed"
python3 - "$fork_target" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["policies"]["UserCustom"] == 1
assert "DisableAppUpdate" not in d["policies"]
PY

# Chromium merge sets DoH off, ECH false, BuiltInDnsClientEnabled false, and leaves no stray files in managed/
cr_dir="$2/cr/policies/managed"
mkdir -p "$cr_dir"
cr="$cr_dir/siteblock.json"
printf '\''{"HomepageLocation":"https://example.org"}\n'\'' > "$cr"
merge_policy_json "$cr" chromium
python3 - "$cr" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["HomepageLocation"] == "https://example.org"
assert d["DnsOverHttpsMode"] == "off"
assert d["EncryptedClientHelloEnabled"] is False
assert d["BuiltInDnsClientEnabled"] is False
PY
[[ $(ls -A "$cr_dir") == "siteblock.json" ]]

# Missing both python3 and jq safely skips seeding without creating an override file
no_tool_target="$2/notool/policies.json"
empty_bin="$2/empty_bin"
mkdir -p "$empty_bin"
ln -sf "$(command -v dirname)" "$empty_bin/dirname"
ln -sf "$(command -v mkdir)" "$empty_bin/mkdir"
ln -sf "$(command -v mktemp)" "$empty_bin/mktemp"
ln -sf "$(command -v rm)" "$empty_bin/rm"
PATH="$empty_bin" merge_policy_json "$no_tool_target" firefox "$seed"
[[ ! -e $no_tool_target ]]

# Verify jq fallback preserves seed policies & sets Chromium BuiltInDnsClientEnabled
if command -v jq >/dev/null 2>&1; then
  jq_bin="$2/jq_bin"
  mkdir -p "$jq_bin"
  for cmd in dirname mkdir mktemp rm chmod mv jq; do
    ln -sf "$(command -v "$cmd")" "$jq_bin/$cmd"
  done
  jq_ff="$2/jq_ff/policies.json"
  PATH="$jq_bin" merge_policy_json "$jq_ff" firefox "$seed"
  jq -e '\''.policies.DisableAppUpdate == true and .policies.DNSOverHTTPS.Enabled == false and .policies.DNSOverHTTPS.Locked == true and .policies.DisableEncryptedClientHello == true'\'' "$jq_ff" >/dev/null
  jq_cr="$2/jq_cr/policies/managed/siteblock.json"
  mkdir -p "$(dirname "$jq_cr")"
  printf '\''{"KeepMe":1}\n'\'' > "$jq_cr"
  PATH="$jq_bin" merge_policy_json "$jq_cr" chromium
  jq -e '\''.KeepMe == 1 and .DnsOverHttpsMode == "off" and .EncryptedClientHelloEnabled == false and .BuiltInDnsClientEnabled == false'\'' "$jq_cr" >/dev/null
fi
' _ "$TMPD/merge.sh" "$TMPD"
echo "installer & policy merge tests OK"

echo "=== CLI unit tests ==="
awk '/^case "\$\{1:-help\}"/{exit} {print}' "$TMPD/cli.sh" > "$TMPD/cli_funcs.sh"
bash -c '
set -euo pipefail
source "$1"

assert_eq() {
  local label=$1 got=$2 want=$3
  [[ $got == "$want" ]] || { echo "FAIL [$label]: got=<$got> want=<$want>" >&2; exit 1; }
}

assert_eq "norm url+query" "$(normalize "https://USER:PASS@WWW.YouTube.COM:443/watch?v=1#top")" "youtube.com"
assert_eq "norm query only" "$(normalize "https://example.com?foo=bar")" "example.com"
assert_eq "norm trailing dot" "$(normalize "  Reddit.COM.  ")" "reddit.com"
assert_eq "norm ig profile" "$(normalize "https://www.instagram.com/@some_user/?igsh=abc")" "instagram.com"
assert_eq "norm quoted url" "$(normalize "\"https://www.instagram.com/reels/\"")" "instagram.com"
assert_eq "norm single-quoted" "$(normalize "'"'https://instagram.com/'"'")" "instagram.com"

valid_domain "x.com"
valid_domain "my-site.co.uk"
! valid_domain "com"
! valid_domain "x"
! valid_domain "foo..com"
! valid_domain "a-.com"
! valid_domain ""

valid_days "daily"
valid_days "mon-fri"
valid_days "fri-sun"
valid_days "mon,wed,fri"
! valid_days "funday"
valid_window "09:00-17:00"
valid_window "22:00-06:00"
! valid_window "25:00-06:00"

assert_eq "dur 6h" "$(parse_duration "6h")" "21600"
assert_eq "dur 1h30m" "$(parse_duration "1h30m")" "5400"
assert_eq "dur 6 hours" "$(parse_duration "6 hours")" "21600"
assert_eq "dur 08m octal" "$(parse_duration "08m")" "480"
assert_eq "dur 09h octal" "$(parse_duration "09h")" "32400"
assert_eq "dur 08 octal" "$(parse_duration "08")" "8"
assert_eq "dur 2 days" "$(parse_duration "2 days")" "172800"
assert_eq "dur 0s" "$(parse_duration "0s")" "0"
! parse_duration "abc"
! parse_duration ""
! parse_duration "1s1"

assert_eq "fmt 0" "$(fmt_secs 0)" "0s"
assert_eq "fmt 45" "$(fmt_secs 45)" "45s"
assert_eq "fmt 3661" "$(fmt_secs 3661)" "1h 1m 1s"
assert_eq "fmt 90061" "$(fmt_secs 90061)" "1d 1h 1m 1s"
assert_eq "fmt neg" "$(fmt_secs -5)" "0s"

BL="$2/blocklist.txt"
TIMED="$2/timed.txt"
SCHEDULES="$2/schedules.txt"
LOCK="$2/siteblock.lock"
ENFORCE="$2/fake-enforce.sh"
printf "#!/usr/bin/env bash\nexit 0\n" > "$ENFORCE"
chmod +x "$ENFORCE"
printf "BADSITE.COM\r\nother.org#inline comment\nhttps://www.instagram.com/reels/#frag\n#commented.com\n" > "$BL"

is_permanent "badsite.com"
is_permanent "sub.badsite.com"
is_permanent "other.org"
is_permanent "m.other.org"
is_permanent "instagram.com"
is_permanent "www.instagram.com"
is_permanent "m.instagram.com"
! is_permanent "commented.com"
! is_permanent "good.com"

# timed_update add / rm / lock enforcement
printf "YouTube.COM 9999999999\r\nreddit.com 9999999999\nkeep.org 9999999999\n" > "$TIMED"
timed_update add "youtube.com" "8888888888"
[[ $(grep -ci "^youtube.com " "$TIMED") -eq 1 ]]
[[ $(grep "^youtube.com " "$TIMED") == "youtube.com 8888888888" ]]

removed=$(timed_update rm "youtube.com" "reddit.com" "missing.com")
printf "%s\n" "$removed" | grep -qxF "youtube.com"
printf "%s\n" "$removed" | grep -qxF "reddit.com"
! printf "%s\n" "$removed" | grep -qxF "missing.com"
[[ $(cat "$TIMED") == "keep.org 9999999999" ]]

# --lock cannot be unblocked or shortened even with --force; --extend preserves lock
require_root() { :; }
now=$(date +%s)
orig_exp=$(( now + 7200 ))
printf "youtube.com %s\n" "$orig_exp" > "$TIMED"
! ( cmd_block youtube.com 30m </dev/null >/dev/null 2>&1 )
cmd_block --extend youtube.com 1h >/dev/null
new_exp=$(awk '\''$1=="youtube.com"{print $2}'\'' "$TIMED")
(( new_exp == orig_exp + 3600 ))
cmd_block --force youtube.com 30m >/dev/null
forced_exp=$(awk '\''$1=="youtube.com"{print $2}'\'' "$TIMED")
(( forced_exp < orig_exp ))

# Locked block
cmd_block --lock twitter.com 2h >/dev/null
grep -q "^twitter.com [0-9]* locked$" "$TIMED"
lock_res=$(timed_update rm "twitter.com")
[[ $lock_res == "LOCKED:twitter.com" ]]
grep -q "^twitter.com " "$TIMED"
! ( cmd_block --force twitter.com 30m </dev/null >/dev/null 2>&1 )
cmd_block --extend twitter.com 1h >/dev/null
grep -q "^twitter.com [0-9]* locked$" "$TIMED"

# Permanent domain refused in schedule add
: > "$SCHEDULES"
! ( cmd_schedule add badsite.com daily 09:00-17:00 >/dev/null 2>&1 )
cmd_schedule add youtube.com mon-fri 09:00-17:00 >/dev/null
grep -q "^youtube.com mon-fri 09:00-17:00$" "$SCHEDULES"
cmd_schedule rm youtube.com >/dev/null
[[ ! -s $SCHEDULES ]]

# cmd_version & cmd_help
[[ $(cmd_version) == "siteblock v$SITEBLOCK_VERSION" ]]
cmd_help | grep -q "siteblock update"
cmd_help | grep -q "siteblock version"

# validate_installer accepts real installer and rejects HTML / wrong script / broken syntax
validate_installer "$3/siteblock-install.sh"
printf "<html><body>Captive portal</body></html>\n" > "$2/bad_html.sh"
! validate_installer "$2/bad_html.sh"
printf "#!/usr/bin/env bash\necho wrong script\n" > "$2/bad_marker.sh"
! validate_installer "$2/bad_marker.sh"
printf "#!/usr/bin/env bash\n# siteblock-install.sh\nif true; then\n" > "$2/bad_syntax.sh"
! validate_installer "$2/bad_syntax.sh"

# cmd_update tests with stubbed curl (zero network calls)
mkdir -p "$2/bin"
cat > "$2/bin/curl" <<'\''STUB'\''
#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  if [[ $1 == "-o" ]]; then out=$2; shift 2; else shift; fi
done
cp "$FAKE_INSTALLER" "$out"
STUB
chmod +x "$2/bin/curl"
export PATH="$2/bin:$PATH"

# Rejects HTML captive portal (never executes it)
export FAKE_INSTALLER="$2/bad_html.sh"
! ( cmd_update >/dev/null 2>&1 )

# Rejects syntax-broken installer (never executes it)
export FAKE_INSTALLER="$2/bad_syntax.sh"
! ( cmd_update >/dev/null 2>&1 )

# Same version short-circuits cleanly without executing installer
log_file="$2/update_args.log"
cat > "$2/same_ver.sh" <<STUB
#!/usr/bin/env bash
# siteblock-install.sh
SITEBLOCK_VERSION="$SITEBLOCK_VERSION"
printf "%s\n" "\$*" > "$log_file"
STUB
export FAKE_INSTALLER="$2/same_ver.sh"
rm -f "$log_file"
out=$(cmd_update)
[[ $out == *"Already up to date (v$SITEBLOCK_VERSION)"* ]]
[[ ! -e $log_file ]]

# Same version with --refresh-doh runs installer with --upgrade --refresh-doh
( cmd_update --refresh-doh >/dev/null )
[[ $(cat "$log_file") == "--upgrade --refresh-doh" ]]

# Same version with --refresh-browsers runs installer with --upgrade --refresh-browsers
( cmd_update --refresh-browsers >/dev/null )
[[ $(cat "$log_file") == "--upgrade --refresh-browsers" ]]

# Combined --refresh-doh --refresh-browsers forwards both flags
( cmd_update --refresh-doh --refresh-browsers >/dev/null )
[[ $(cat "$log_file") == "--upgrade --refresh-doh --refresh-browsers" ]]

# Same version with --force runs installer with --upgrade
( cmd_update --force >/dev/null )
[[ $(cat "$log_file") == "--upgrade" ]]

# Newer version prints upgrade arrow and runs installer with --upgrade
cat > "$2/new_ver.sh" <<STUB
#!/usr/bin/env bash
# siteblock-install.sh
SITEBLOCK_VERSION="9.9.9"
printf "%s\n" "\$*" > "$log_file"
STUB
export FAKE_INSTALLER="$2/new_ver.sh"
out=$(cmd_update)
[[ $out == *"v$SITEBLOCK_VERSION -> v9.9.9"* ]]
[[ $(cat "$log_file") == "--upgrade" ]]

# Unknown option rejected; --help works
! ( cmd_update --bogus >/dev/null 2>&1 )
( cmd_update --help | grep -q -- "--refresh-doh" )
( cmd_update --help | grep -q -- "--refresh-browsers" )

echo "CLI unit tests OK"
' _ "$TMPD/cli_funcs.sh" "$TMPD" "$REPO_ROOT"

echo "=== Enforcer unit tests ==="
for ip in \
  76.76.2.0/24 76.76.10.0/24 2606:1a40::/48 2606:1a40:1::/48 \
  104.16.248.249 104.16.249.249 2606:4700::6810:f8f9 2606:4700::6810:f9f9 \
  1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 2606:4700:4700::1112 2606:4700:4700::1113 \
  9.9.9.10 149.112.112.10 9.9.9.11 149.112.112.11 2620:fe::10 2620:fe::11 \
  94.140.14.15 94.140.15.16 94.140.14.140 94.140.14.141 \
  2a10:50c0::bad1:ff 2a10:50c0::bad2:ff 2a10:50c0::1:ff 2a10:50c0::2:ff \
  208.67.222.123 208.67.220.123 2620:119:35::123 2620:119:53::123; do
  grep -qxF "$ip" "$REPO_ROOT/siteblock-install.sh" || { echo "MISSING in doh-ips.txt: $ip" >&2; exit 1; }
  grep -qF "$ip" "$TMPD/enforce.sh" || { echo "MISSING in enforce fallback: $ip" >&2; exit 1; }
done
grep -q "^OnBootSec=10s$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^OnUnitActiveSec=15min$" "$REPO_ROOT/siteblock-install.sh"
grep -q -- "--connbytes 0:10" "$TMPD/enforce.sh"

bash -c '
set -euo pipefail
DOMAIN_RE='\''^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'\''
eval "$(awk "/^normalize_domain\(\)/,/^}/" "$1")"
eval "$(awk "/^read_list\(\)/,/^}/" "$1")"
eval "$(awk "/^day_num\(\)/,/^}/" "$1")"
eval "$(awk "/^day_matches\(\)/,/^}/" "$1")"
eval "$(awk "/^hhmm_to_int\(\)/,/^}/" "$1")"
eval "$(awk "/^schedule_active_now\(\)/,/^}/" "$1")"
eval "$(awk "/^next_schedule_ts\(\)/,/^}/" "$1")"
eval "$(awk "/^is_sni_skip\(\)/,/^}/" "$1")"
eval "$(awk "/^sni_hex\(\)/,/^}/" "$1")"
eval "$(awk "/^dig_resolver\(\)/,/^}/" "$1")"
eval "$(awk "/^is_routable_ip\(\)/,/^}/" "$1")"
eval "$(awk "/^build_rules\(\)/,/^}/" "$1")"

# normalize_domain & read_list accept full URLs pasted directly into blocklists
[[ $(normalize_domain "https://www.instagram.com/reels/abc/?igsh=1#top") == "instagram.com" ]]
[[ $(normalize_domain "http://USER:PASS@WWW.Example.COM:8080/path") == "example.com" ]]
printf "https://www.instagram.com/\r\nhttps://www.tiktok.com/@user?a=1#frag\n# https://ignored.com/\nbad..com\n" > "$2/urls.txt"
mapfile -t parsed_urls < <(read_list "$2/urls.txt")
[[ ${parsed_urls[*]} == "instagram.com tiktok.com" ]]

# RFC 6066 SNI format: 00 + 2-byte big-endian len + bytes
[[ $(sni_hex "x.com") == "00 00 05 78 2e 63 6f 6d" ]]
[[ $(sni_hex "fb.com") == "00 00 06 66 62 2e 63 6f 6d" ]]

# dig_resolver omits @server (uses /etc/resolv.conf) when DNS_UID != 0 and RESOLVER is external
DNS_UID=0 RESOLVER=1.1.1.1
[[ $(dig_resolver) == "1.1.1.1" ]]
DNS_UID=999 RESOLVER=1.1.1.1
[[ -z $(dig_resolver) ]]
DNS_UID=999 RESOLVER=127.0.0.53
[[ $(dig_resolver) == "127.0.0.53" ]]
DNS_UID=999 RESOLVER=::1
[[ $(dig_resolver) == "::1" ]]

# is_routable_ip filters sinkhole and loopback addresses
is_routable_ip "93.184.216.34"
is_routable_ip "2606:2800:220:1:248:1893:25c8:1946"
! is_routable_ip "0.0.0.0"
! is_routable_ip "127.0.0.1"
! is_routable_ip "127.0.0.53"
! is_routable_ip "::"
! is_routable_ip "::1"
! is_routable_ip ""

# Schedule matching: normal, overnight, wrap-around days, leading zeros
day_matches "mon-fri" 1
day_matches "mon-fri" 5
! day_matches "mon-fri" 6
day_matches "fri-sun" 7
day_matches "daily" 3
schedule_active_now "mon-fri" "09:00-17:00" 1 900
! schedule_active_now "mon-fri" "09:00-17:00" 1 1700
schedule_active_now "mon-fri" "22:00-06:00" 1 2230
schedule_active_now "mon-fri" "22:00-06:00" 6 530
! schedule_active_now "mon-fri" "22:00-06:00" 7 530
schedule_active_now "daily" "08:05-09:09" 2 805
next_ts=$(next_schedule_ts "daily" "09:00-17:00" "$(date +%s)")
(( next_ts > $(date +%s) ))

# Auto short-domain protection + explicit SNI_SKIP
SNI_SKIP=("custom.org")
is_sni_skip "x.com"
is_sni_skip "fb.com"
is_sni_skip "t.co"
is_sni_skip "custom.org"
! is_sni_skip "youtube.com"

# build_rules emits DNS_UID, Control D CIDRs, connbytes, --icase, RFC 6066 SNI
DNS_UID=0
BLOCK_IPS=0
DOH_V4=(1.1.1.1 76.76.2.0/24 76.76.10.0/24)
DOH_V6=(2606:4700:4700::1111 2a10:50c0::ad1:ff 2620:119:35::35 2a0d:2a00:1::2 2606:1a40::/48 2606:1a40:1::/48)
DOMAINS=("fb.com" "instagram.com" "youtube.com")
CONNBYTES_OPT="-m connbytes --connbytes 0:10 --connbytes-dir original --connbytes-mode packets "
rules4=$(build_rules 4)
rules6=$(build_rules 6)
grep -q -- "--uid-owner 0" <<< "$rules4"
grep -q -- "-d 76.76.2.0/24" <<< "$rules4"
grep -q -- "-d 76.76.10.0/24" <<< "$rules4"
grep -q -- "-d 2606:1a40::/48" <<< "$rules6"
grep -q -- "-d 2606:1a40:1::/48" <<< "$rules6"
grep -q -- "--connbytes 0:10" <<< "$rules4"
grep -q -- "--hex-string \"|00 00 06 66 62 2e 63 6f 6d|\"" <<< "$rules4"
grep -q -- "--string \".fb.com\" --algo bm --icase" <<< "$rules4"
grep -q -- "--string instagram.com --algo bm --icase" <<< "$rules4"
grep -q -- "--string youtube.com --algo bm --icase" <<< "$rules4"
! grep -E -- "--hex-string.*--icase" <<< "$rules4"

# Verify DNS_UID custom exemption works
DNS_UID=999
rules_uid=$(build_rules 4)
grep -q -- "--uid-owner 999" <<< "$rules_uid"

# comm -13 detects newly activated domains (e.g. schedule window start)
printf "alpha.com\n" > "$2/prev_domains"
mapfile -t newly_active < <(comm -13 <(sort -u "$2/prev_domains") <(printf "%s\n" "alpha.com" "youtube.com"))
[[ ${newly_active[*]} == "youtube.com" ]]
mapfile -t no_new < <(comm -13 <(sort -u "$2/prev_domains") <(printf "%s\n" "alpha.com"))
(( ${#no_new[@]} == 0 ))

# Enforcer fallback DOH_V4/DOH_V6 arrays contain Control D CIDRs
grep -q "76\.76\.2\.0/24" "$1"
grep -q "76\.76\.10\.0/24" "$1"
grep -q "2606:1a40::/48" "$1"
grep -q "2606:1a40:1::/48" "$1"

# update_hosts awk logic preserves lines when END marker is missing
hosts_awk='\''
  /^# BEGIN siteblock$/ { inblk=1; buf=$0 ORS; next }
  inblk {
    buf=buf $0 ORS
    if (/^# END siteblock$/) { inblk=0; buf="" }
    next
  }
  { print }
  END { if (inblk) printf "%s", buf }
'\''
printf "127.0.0.1 localhost\n# BEGIN siteblock\n0.0.0.0 old.com\n# END siteblock\n127.0.1.1 host\n" > "$2/h1"
[[ $(awk "$hosts_awk" "$2/h1") == $'\''127.0.0.1 localhost\n127.0.1.1 host'\'' ]]
printf "127.0.0.1 localhost\n# BEGIN siteblock\n127.0.1.1 keepme\n" > "$2/h2"
[[ $(awk "$hosts_awk" "$2/h2") == "$(cat "$2/h2")" ]]

echo "Enforcer unit tests OK"
' _ "$TMPD/enforce.sh" "$TMPD"

echo "ALL TESTS PASSED"
