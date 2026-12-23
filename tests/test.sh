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
bash "$REPO_ROOT/siteblock-install.sh" --version | grep -qE '^siteblock installer v[0-9]+\.[0-9]+\.[0-9]+$'
! bash "$REPO_ROOT/siteblock-install.sh" -- -bad >/dev/null 2>&1
! bash "$REPO_ROOT/siteblock-timed-upgrade.sh" --unknown >/dev/null 2>&1

inst_ver=$(sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$REPO_ROOT/siteblock-install.sh" | head -n 1)
cli_ver=$(sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$TMPD/cli.sh" | head -n 1)
inst_url=$(sed -n 's/^INSTALL_URL="\([^"]*\)"$/\1/p' "$REPO_ROOT/siteblock-install.sh" | head -n 1)
cli_url=$(sed -n 's/^UPDATE_URL="\([^"]*\)"$/\1/p' "$TMPD/cli.sh" | head -n 1)
[[ $inst_ver == "1.1.0" && $inst_ver == "$cli_ver" ]]
[[ -n $inst_url && $inst_url == "$cli_url" ]]

# Test merge_policy_json preserves existing keys (Firefox & Chromium)
awk '/^merge_policy_json\(\)/,/^}/' "$REPO_ROOT/siteblock-install.sh" > "$TMPD/merge.sh"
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

cr="$2/siteblock.json"
printf '\''{"HomepageLocation":"https://example.org"}\n'\'' > "$cr"
merge_policy_json "$cr" chromium
python3 - "$cr" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["HomepageLocation"] == "https://example.org"
assert d["DnsOverHttpsMode"] == "off"
assert d["EncryptedClientHelloEnabled"] is False
PY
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
ADULT="$2/adult.txt"
TIMED="$2/timed.txt"
SCHEDULES="$2/schedules.txt"
LOCK="$2/siteblock.lock"
ENFORCE="$2/fake-enforce.sh"
printf "#!/usr/bin/env bash\nexit 0\n" > "$ENFORCE"
chmod +x "$ENFORCE"
printf "BADSITE.COM\r\nother.org#inline comment\n#commented.com\n" > "$BL"
printf "ADULTONLY.COM\r\n" > "$ADULT"

is_permanent "badsite.com"
is_permanent "sub.badsite.com"
is_permanent "other.org"
is_permanent "m.other.org"
is_permanent "adultonly.com"
is_permanent "www.adultonly.com"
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

# Permanent domain (both blocklist & adult) refused in block and schedule add
: > "$SCHEDULES"
! ( cmd_block adultonly.com 1h </dev/null >/dev/null 2>&1 )
! ( cmd_schedule add badsite.com daily 09:00-17:00 >/dev/null 2>&1 )
! ( cmd_schedule add adultonly.com daily 09:00-17:00 >/dev/null 2>&1 )
cmd_schedule add youtube.com mon-fri 09:00-17:00 >/dev/null
grep -q "^youtube.com mon-fri 09:00-17:00$" "$SCHEDULES"
cmd_schedule rm youtube.com >/dev/null
[[ ! -s $SCHEDULES ]]

# cmd_adult adds to ADULT (and can upgrade an existing BL domain), cmd_add skips domains in ADULT
cmd_adult "https://www.NewAdult.ORG/page" "badsite.com" >/dev/null
grep -qxF "newadult.org" "$ADULT"
grep -qxF "badsite.com" "$ADULT"
cmd_adult "newadult.org" >/dev/null
[[ $(grep -c "^newadult.org$" "$ADULT") -eq 1 ]]
cmd_add "newadult.org" >/dev/null
! grep -qxF "newadult.org" "$BL"
cmd_adult list | grep -qxF "newadult.org"
cmd_list | grep -qxF "badsite.com"
cmd_list | grep -qxF "newadult.org"

# cmd_version & cmd_help
[[ $(cmd_version) == "siteblock v$SITEBLOCK_VERSION" ]]
cmd_help | grep -q "siteblock adult"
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

echo "CLI unit tests OK"
' _ "$TMPD/cli_funcs.sh" "$TMPD" "$REPO_ROOT"

echo "=== Enforcer unit tests ==="
grep -q "^76\.76\.2\.0/24$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^76\.76\.10\.0/24$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^2606:1a40::/48$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^2606:1a40:1::/48$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^OnBootSec=10s$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^OnUnitActiveSec=15min$" "$REPO_ROOT/siteblock-install.sh"
grep -q "^PathChanged=/etc/siteblock/adult\.txt$" "$REPO_ROOT/siteblock-install.sh"

bash -c '
set -euo pipefail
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
DOMAINS=("fb.com" "youtube.com")
CONNBYTES_OPT="-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets "
rules4=$(build_rules 4)
rules6=$(build_rules 6)
grep -q -- "--uid-owner 0" <<< "$rules4"
grep -q -- "-d 76.76.2.0/24" <<< "$rules4"
grep -q -- "-d 76.76.10.0/24" <<< "$rules4"
grep -q -- "-d 2606:1a40::/48" <<< "$rules6"
grep -q -- "-d 2606:1a40:1::/48" <<< "$rules6"
grep -q -- "--connbytes 0:3" <<< "$rules4"
grep -q -- "--hex-string \"|00 00 06 66 62 2e 63 6f 6d|\"" <<< "$rules4"
grep -q -- "--string \".fb.com\" --algo bm --icase" <<< "$rules4"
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

# Test actual update_hosts split, adult-only additive persistence, anchored sed uninstall safety, and missing END handling
eval "$(awk "/^update_hosts\(\)/,/^}/" "$1")"
DOMAIN_RE='\''^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'\''

# Non-adult PERM_DOMAINS (blocklist.txt) with empty ADULT_DOMAINS omits # BEGIN siteblock-permanent
printf "127.0.0.1 localhost\n127.0.1.1 host\n" > "$2/h_empty"
ADULT_DOMAINS=() PERM_DOMAINS=("regular.com") DOMAINS=("regular.com" "youtube.com")
update_hosts "$2/h_empty"
! grep -q "^# BEGIN siteblock-permanent$" "$2/h_empty"
grep -q "^# BEGIN siteblock$" "$2/h_empty"
grep -q "^0\.0\.0\.0 regular\.com$" "$2/h_empty"
grep -q "^0\.0\.0\.0 youtube\.com$" "$2/h_empty"

# Only ADULT_DOMAINS go in # BEGIN siteblock-permanent; regular blocklist + temp go in # BEGIN siteblock
printf "127.0.0.1 localhost\n# BEGIN siteblock\n0.0.0.0 old.com\n# END siteblock\n127.0.1.1 host\n" > "$2/h1"
ADULT_DOMAINS=("adult1.com") PERM_DOMAINS=("regular.com" "adult1.com") DOMAINS=("regular.com" "adult1.com" "youtube.com")
update_hosts "$2/h1"
grep -q "^127\.0\.0\.1 localhost$" "$2/h1"
grep -q "^127\.0\.1\.1 host$" "$2/h1"
perm_sec=$(awk "/^# BEGIN siteblock-permanent$/{f=1;next}/^# END siteblock-permanent$/{f=0;next}f" "$2/h1")
temp_sec=$(awk "/^# BEGIN siteblock$/{f=1;next}/^# END siteblock$/{f=0;next}f" "$2/h1")
grep -q "^0\.0\.0\.0 adult1\.com$" <<< "$perm_sec"
! grep -q "regular\.com" <<< "$perm_sec"
! grep -q "youtube\.com" <<< "$perm_sec"
grep -q "^0\.0\.0\.0 regular\.com$" <<< "$temp_sec"
grep -q "^0\.0\.0\.0 youtube\.com$" <<< "$temp_sec"
! grep -q "adult1\.com" <<< "$temp_sec"

# Persisted adult domain survives even after removal from ADULT_DOMAINS
ADULT_DOMAINS=("adult2.com") PERM_DOMAINS=("adult2.com") DOMAINS=("adult2.com" "reddit.com")
update_hosts "$2/h1"
perm_sec=$(awk "/^# BEGIN siteblock-permanent$/{f=1;next}/^# END siteblock-permanent$/{f=0;next}f" "$2/h1")
grep -q "^0\.0\.0\.0 adult1\.com$" <<< "$perm_sec"
grep -q "^0\.0\.0\.0 adult2\.com$" <<< "$perm_sec"

# Anchored uninstall sed removes ONLY temp section (incl. regular blocklist + temp), leaving adult section intact
cp "$2/h1" "$2/h_uninst"
sed -i "/^# BEGIN siteblock$/,/^# END siteblock$/d" "$2/h_uninst"
! grep -q "^# BEGIN siteblock$" "$2/h_uninst"
! grep -q "regular\.com" "$2/h_uninst"
! grep -q "reddit\.com" "$2/h_uninst"
grep -q "^# BEGIN siteblock-permanent$" "$2/h_uninst"
grep -q "^0\.0\.0\.0 adult1\.com$" "$2/h_uninst"
grep -q "^0\.0\.0\.0 adult2\.com$" "$2/h_uninst"

# Missing # END markers preserve trailing lines
printf "127.0.0.1 localhost\n# BEGIN siteblock\n127.0.1.1 keepme\n" > "$2/h2"
ADULT_DOMAINS=() PERM_DOMAINS=() DOMAINS=()
update_hosts "$2/h2"
grep -q "^127\.0\.1\.1 keepme$" "$2/h2"
printf "127.0.0.1 localhost\n# BEGIN siteblock-permanent\n127.0.1.1 keepperm\n" > "$2/h3"
ADULT_DOMAINS=() PERM_DOMAINS=() DOMAINS=()
update_hosts "$2/h3"
grep -q "^127\.0\.1\.1 keepperm$" "$2/h3"

# Invalid lines injected inside # BEGIN siteblock-permanent are ignored
printf "127.0.0.1 localhost\n# BEGIN siteblock-permanent\n0.0.0.0 bad..domain\n0.0.0.0 kept.org\n# END siteblock-permanent\n" > "$2/h4"
ADULT_DOMAINS=() PERM_DOMAINS=() DOMAINS=()
update_hosts "$2/h4"
grep -q "^0\.0\.0\.0 kept\.org$" "$2/h4"
! grep -q "bad\.\.domain" "$2/h4"

# Verify update_browser_policies uses ONLY ADULT_DOMAINS (never regular PERM_DOMAINS)
bpol_src=$(awk "/^update_browser_policies\(\)/,/^}/" "$1")
grep -q "ADULT_DOMAINS" <<< "$bpol_src"
! grep -q "PERM_DOMAINS" <<< "$bpol_src"

# Test merge_perm_policy_json (python3 path + jq fallback if available)
eval "$(awk "/^merge_perm_policy_json\(\)/,/^}/" "$1")"

# Empty domain list does not create a file
merge_perm_policy_json "$2/never_created.json" chromium
[[ ! -e "$2/never_created.json" ]]

# Chromium additive union + dedup + idempotency
cr_perm="$2/siteblock-permanent.json"
merge_perm_policy_json "$cr_perm" chromium adult1.com adult2.com
merge_perm_policy_json "$cr_perm" chromium ADULT2.COM adult3.com
python3 - "$cr_perm" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
assert d["URLBlocklist"] == ["adult1.com", "adult2.com", "adult3.com"], d
PY
cp "$cr_perm" "$2/cr_before.json"
merge_perm_policy_json "$cr_perm" chromium adult1.com
cmp -s "$cr_perm" "$2/cr_before.json"

# Firefox merges WebsiteFilter.Block while preserving existing keys and additive union
ff_perm="$2/ff-policies.json"
printf '\''{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true},"DisableEncryptedClientHello":true,"CustomKey":"keep"}}\n'\'' > "$ff_perm"
merge_perm_policy_json "$ff_perm" firefox adult1.com
merge_perm_policy_json "$ff_perm" firefox adult2.com
python3 - "$ff_perm" <<'\''PY'\''
import json, sys
d = json.load(open(sys.argv[1]))
p = d["policies"]
assert p["DNSOverHTTPS"] == {"Enabled": False, "Locked": True}
assert p["DisableEncryptedClientHello"] is True
assert p["CustomKey"] == "keep"
assert p["WebsiteFilter"]["Block"] == ["*://*.adult1.com/*", "*://*.adult2.com/*"], p
PY

# 1000-entry cap preserves existing entries first and warns on stderr
python3 - "$2/cap_cr.json" "$2/cap_ff.json" <<'\''PY'\''
import json, sys
existing = [f"old{i}.com" for i in range(999)]
json.dump({"URLBlocklist": existing}, open(sys.argv[1], "w"))
json.dump({"policies": {"WebsiteFilter": {"Block": [f"*://*.{d}/*" for d in existing]}}}, open(sys.argv[2], "w"))
PY
cap_err_cr=$(merge_perm_policy_json "$2/cap_cr.json" chromium z1.com z2.com z3.com 2>&1)
[[ $cap_err_cr == *"1000"* && $cap_err_cr == *"2"* ]]
cap_err_ff=$(merge_perm_policy_json "$2/cap_ff.json" firefox z1.com z2.com z3.com 2>&1)
[[ $cap_err_ff == *"1000"* && $cap_err_ff == *"2"* ]]
python3 - "$2/cap_cr.json" "$2/cap_ff.json" <<'\''PY'\''
import json, sys
cr = json.load(open(sys.argv[1]))["URLBlocklist"]
ff = json.load(open(sys.argv[2]))["policies"]["WebsiteFilter"]["Block"]
assert len(cr) == 1000 and cr[0] == "old0.com" and cr[999] == "z1.com"
assert len(ff) == 1000 and ff[0] == "*://*.old0.com/*" and ff[999] == "*://*.z1.com/*"
PY

# Verify jq fallback path produces identical results when jq is installed
if command -v jq >/dev/null 2>&1; then
  jq_path=$(command -v jq)
  mkdir -p "$2/jq_only_bin"
  ln -sf "$jq_path" "$2/jq_only_bin/jq"
  for tool in awk cat chattr chmod cmp dirname mkdir mktemp mv rm sort tr; do
    p=$(command -v "$tool" 2>/dev/null || true)
    [[ $p == /* ]] && ln -sf "$p" "$2/jq_only_bin/$tool"
  done
  PATH="$2/jq_only_bin" merge_perm_policy_json "$2/jq_cr.json" chromium alpha.com beta.com
  PATH="$2/jq_only_bin" merge_perm_policy_json "$2/jq_cr.json" chromium gamma.com
  python3 - "$2/jq_cr.json" <<'\''PY'\''
import json, sys
assert json.load(open(sys.argv[1]))["URLBlocklist"] == ["alpha.com", "beta.com", "gamma.com"]
PY
  printf '\''{"policies":{"Custom":"ok","WebsiteFilter":{"Block":["*://*.keep.com/*"]}}}\n'\'' > "$2/jq_ff.json"
  PATH="$2/jq_only_bin" merge_perm_policy_json "$2/jq_ff.json" firefox new.com
  python3 - "$2/jq_ff.json" <<'\''PY'\''
import json, sys
p = json.load(open(sys.argv[1]))["policies"]
assert p["Custom"] == "ok"
assert p["WebsiteFilter"]["Block"] == ["*://*.keep.com/*", "*://*.new.com/*"]
PY
  python3 - "$2/jq_cap.json" <<'\''PY'\''
import json, sys
json.dump({"URLBlocklist": [f"old{i}.com" for i in range(999)]}, open(sys.argv[1], "w"))
PY
  jq_cap_err=$(PATH="$2/jq_only_bin" merge_perm_policy_json "$2/jq_cap.json" chromium a.com b.com c.com 2>&1)
  [[ $jq_cap_err == *"1000"* && $jq_cap_err == *"2"* ]]
  python3 - "$2/jq_cap.json" <<'\''PY'\''
import json, sys
cr = json.load(open(sys.argv[1]))["URLBlocklist"]
assert len(cr) == 1000 and cr[0] == "old0.com" and cr[999] == "a.com"
PY
fi

echo "Enforcer unit tests OK"
' _ "$TMPD/enforce.sh" "$TMPD"

echo "ALL TESTS PASSED"
