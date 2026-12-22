#!/usr/bin/env bash
# siteblock-timed-upgrade.sh
# Upgrades an existing "siteblock" install with any-site timed blocking and the improved CLI.
# Permanent blocks (adult sites) can never be timed or unlocked.
#
# Usage: sudo ./siteblock-timed-upgrade.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0"; exit 1; }

ENFORCER=/usr/local/sbin/siteblock-enforce
CLI=/usr/local/sbin/siteblock
CONF_DIR=/etc/siteblock
TIMED=$CONF_DIR/timed.txt
SOCIAL=$CONF_DIR/social.txt
SNI_SKIP=$CONF_DIR/sni-skip.txt

mkdir -p "$CONF_DIR"
[[ -f $TIMED ]] || : > "$TIMED"
chmod 644 "$TIMED"
chown root:root "$TIMED" 2>/dev/null || true
chattr -a "$TIMED" 2>/dev/null || true

[[ -f $SOCIAL ]] || cat > "$SOCIAL" <<'SOCIAL_EOF'
# Domains eligible for time-limited blocks. Only social sites belong here.
# Base domains only: subdomains (www., m., etc.) are covered automatically.
# Edit this file to add/remove social sites.
x.com
twitter.com
instagram.com
youtube.com
reddit.com
facebook.com
tiktok.com
snapchat.com
threads.net
linkedin.com
SOCIAL_EOF

[[ -f $SNI_SKIP ]] || cat > "$SNI_SKIP" <<'SNI_EOF'
# Names that must NOT be used as a loose substring in the firewall, because
# they appear inside unrelated domains (x.com is inside netflix.com).
# They are blocked with an exact TLS-SNI match instead.
x.com
SNI_EOF
chmod 644 "$SOCIAL" "$SNI_SKIP"

# The original installer makes these files immutable; unlock before writing.
chattr -i "$ENFORCER" "$CLI" 2>/dev/null || true

cat > "$ENFORCER" <<'ENFORCER_EOF'
#!/usr/bin/env bash
# Re-applies all blocking layers. Run by siteblock.timer.
#
# Two kinds of blocks:
#   blocklist.txt  permanent, append-only (adult sites). Never removed here.
#   timed.txt      temporary, any non-permanent site, "domain <expiry-epoch>". Pruned here.
set -uo pipefail

BLOCKLIST=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
SNI_SKIP_FILE=/etc/siteblock/sni-skip.txt
CONF=/etc/siteblock/siteblock.conf
LOCK=/run/siteblock.lock
BLOCK_IPS=0
RESOLVER=1.1.1.1
[[ -r $CONF ]] && . "$CONF"

# Well-known public DoH/DoT resolvers (blocked for non-root on TCP 443)
DOH_V4=(1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112
        94.140.14.14 94.140.15.15 208.67.222.222 208.67.220.220
        185.228.168.9 185.228.169.9)
DOH_V6=(2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888
        2001:4860:4860::8844 2620:fe::fe 2620:fe::9)

modprobe xt_string 2>/dev/null || true

read_list() {  # $1 = file -> normalized valid domains, one per line
  [[ -r $1 ]] || return 0
  tr 'A-Z' 'a-z' < "$1" | sed 's/#.*//; s/[[:space:]]//g' \
    | grep -E '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'
}

mapfile -t SNI_SKIP < <(read_list "$SNI_SKIP_FILE")

in_array() {  # $1 = value, remaining args = array members
  local needle=$1 x; shift
  for x in "$@"; do [[ $x == "$needle" ]] && return 0; done
  return 1
}
is_sni_skip() { ((${#SNI_SKIP[@]})) && in_array "$1" "${SNI_SKIP[@]}"; }

is_permanent() {  # value is permanent if it is, or is under, a blocklist entry
  local d=$1 p
  [[ -r $BLOCKLIST ]] || return 1
  while read -r p _ || [[ -n ${p:-} ]]; do
    [[ -z ${p:-} || ${p:0:1} == '#' ]] && continue
    p=${p,,}
    [[ $d == "$p" || $d == *".$p" ]] && return 0
  done < "$BLOCKLIST"
  return 1
}

hexbytes() {
  printf '%s' "$1" | od -An -v -tx1 | tr -s ' \n' ' ' | sed 's/^ *//; s/ *$//'
}
sni_hex() {  # exact TLS SNI bytes: 2-byte length prefix + name
  local d=$1 len=${#1}
  printf '%02x %02x %s' $((len / 256)) $((len % 256)) "$(hexbytes "$d")"
}

# ---------- temporary (time-limited) blocks ----------
timed_domains=()
if [[ -f $TIMED ]]; then
  exec 9>"$LOCK" 2>/dev/null || true
  flock -w 5 9 2>/dev/null || true
  now=$(date +%s)
  tmp=$(mktemp "$TIMED.XXXXXX" 2>/dev/null) || tmp=""
  while read -r dom exp _ || [[ -n ${dom:-} ]]; do
    [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
    dom=${dom,,}
    [[ $dom =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || continue
    [[ $exp =~ ^[0-9]+$ ]] || continue
    (( exp > now )) || continue
    # Never downgrade or duplicate a permanent block.
    is_permanent "$dom" && continue
    timed_domains+=("$dom")
    [[ -n $tmp ]] && printf '%s %s\n' "$dom" "$exp" >> "$tmp"
  done < "$TIMED"
  if [[ -n $tmp ]]; then
    if ! cmp -s "$tmp" "$TIMED"; then
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$TIMED"
    else
      rm -f "$tmp"
    fi
  fi
  exec 9>&- 2>/dev/null || true
fi

mapfile -t DOMAINS < <(
  {
    tr 'A-Z' 'a-z' < "$BLOCKLIST" | sed 's/#.*//; s/[[:space:]]//g'
    if ((${#timed_domains[@]})); then printf '%s\n' "${timed_domains[@]}"; fi
  } | grep -E '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' | sort -u
)

resolve() {  # $1 = A|AAAA, $2 = regex for valid answers
  local d
  for d in "${DOMAINS[@]}"; do
    dig +short +time=2 +tries=1 @"$RESOLVER" "$d" "$1" "www.$d" "$1" 2>/dev/null
  done | grep -E "$2" | sort -u
}

build_rules() {  # $1 = 4 | 6
  local fam=$1 ip d port hx
  local -a doh ips
  if [[ $fam == 4 ]]; then
    doh=("${DOH_V4[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve A '^([0-9]{1,3}\.){3}[0-9]{1,3}$') || ips=()
  else
    doh=("${DOH_V6[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve AAAA '^[0-9a-f:]+:[0-9a-f:]*$') || ips=()
  fi

  echo "*filter"
  echo ":SITEBLOCK - [0:0]"
  echo "-A SITEBLOCK -m owner --uid-owner 0 -j RETURN"
  echo "-A SITEBLOCK -o lo -j RETURN"
  # Force DNS through the local resolver only
  echo "-A SITEBLOCK -p udp --dport 53 -j REJECT"
  echo "-A SITEBLOCK -p tcp --dport 53 -j REJECT --reject-with tcp-reset"
  # Block DNS-over-TLS and QUIC (QUIC hides the SNI, so force TCP fallback)
  echo "-A SITEBLOCK -p udp --dport 853 -j REJECT"
  echo "-A SITEBLOCK -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
  echo "-A SITEBLOCK -p udp --dport 443 -j REJECT"
  # Block known DoH servers
  for ip in "${doh[@]}"; do
    echo "-A SITEBLOCK -d $ip -p tcp --dport 443 -j REJECT --reject-with tcp-reset"
  done
  # Block domains by name inside the connection (TLS SNI / HTTP Host).
  # Names in sni-skip.txt use an exact (length-prefixed) SNI match instead,
  # because a loose substring match would hit unrelated domains (x.com -> netflix.com).
  for d in "${DOMAINS[@]}"; do
    if is_sni_skip "$d"; then
      hx=$(sni_hex "$d")
      echo "-A SITEBLOCK -p tcp --dport 443 -m string --hex-string \"|$hx|\" --algo bm -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 80 -m string --string \"Host: $d\" --algo bm -j REJECT --reject-with tcp-reset"
    else
      for port in 443 80; do
        echo "-A SITEBLOCK -p tcp --dport $port -m string --string $d --algo bm -j REJECT --reject-with tcp-reset"
      done
    fi
  done
  # Optional: block resolved IPs
  for ip in "${ips[@]:-}"; do
    [[ -n $ip ]] && echo "-A SITEBLOCK -d $ip -j REJECT"
  done
  echo "COMMIT"
}

apply_fw() {  # $1 = iptables bin, $2 = restore bin, $3 = 4|6
  command -v "$1" >/dev/null || return 0
  "$1" -N SITEBLOCK 2>/dev/null || true
  "$1" -C OUTPUT -j SITEBLOCK 2>/dev/null || "$1" -I OUTPUT 1 -j SITEBLOCK
  build_rules "$3" | "$2" --noflush
}

update_hosts() {
  local new d
  new=$(mktemp)
  sed '/# BEGIN siteblock/,/# END siteblock/d' /etc/hosts > "$new"
  {
    echo "# BEGIN siteblock"
    for d in "${DOMAINS[@]}"; do
      echo "0.0.0.0 $d"; echo "0.0.0.0 www.$d"
      echo ":: $d";      echo ":: www.$d"
    done
    echo "# END siteblock"
  } >> "$new"
  if ! cmp -s "$new" /etc/hosts; then
    chattr -i /etc/hosts 2>/dev/null || true
    cat "$new" > /etc/hosts
  fi
  chattr +i /etc/hosts 2>/dev/null || true
  rm -f "$new"
}

apply_fw iptables  iptables-restore  4
apply_fw ip6tables ip6tables-restore 6
update_hosts
ENFORCER_EOF

cat > "$CLI" <<'CLI_EOF'
#!/usr/bin/env bash
set -uo pipefail

BL=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
SOCIAL=/etc/siteblock/social.txt
LOCK=/run/siteblock.lock
ENFORCE=/usr/local/sbin/siteblock-enforce

# ---------- formatting helpers (disabled if not a TTY or NO_COLOR is set) ----------
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_GREEN="" C_YELLOW="" C_RED="" C_CYAN=""
fi

info() { printf '%s[i]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
err()  { printf '%s[ERROR]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }

normalize() {
  echo "$1" | tr 'A-Z' 'a-z' \
    | sed 's#^[a-z][a-z0-9+.-]*://##; s#/.*##; s/:[0-9]*$//; s/^www\.//'
}

valid_domain() {
  [[ $1 =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]
}

# A domain is "permanent" if it is, or is a subdomain of, a blocklist entry.
is_permanent() {
  local d=$1 p
  [[ -r $BL ]] || return 1
  while read -r p _ || [[ -n ${p:-} ]]; do
    [[ -z ${p:-} || ${p:0:1} == '#' ]] && continue
    p=${p,,}
    [[ $d == "$p" || $d == *".$p" ]] && return 0
  done < "$BL"
  return 1
}

# Print a duration in seconds. Accepts "6h", "30m", "2d", "1h30m", "6 hours",
# "90" (seconds). Returns non-zero on bad input.
parse_duration() {
  local s=${1,,} total=0 num unit
  s=${s// /}
  s=${s//hours/h};   s=${s//hour/h}
  s=${s//minutes/m}; s=${s//minute/m}; s=${s//mins/m}; s=${s//min/m}
  s=${s//days/d};    s=${s//day/d}
  s=${s//seconds/s}; s=${s//second/s}; s=${s//secs/s}; s=${s//sec/s}
  [[ -n $s ]] || return 1
  if [[ $s =~ ^[0-9]+$ ]]; then echo "$s"; return 0; fi
  while [[ -n $s ]]; do
    if [[ $s =~ ^([0-9]+)([smhd])(.*)$ ]]; then
      num=${BASH_REMATCH[1]}; unit=${BASH_REMATCH[2]}; s=${BASH_REMATCH[3]}
      case $unit in
        s) total=$((total + num));;
        m) total=$((total + num * 60));;
        h) total=$((total + num * 3600));;
        d) total=$((total + num * 86400));;
      esac
    else
      return 1
    fi
  done
  echo "$total"
}

fmt_secs() {
  local t=$1 d h m s out=""
  (( t < 0 )) && t=0
  d=$((t / 86400)); h=$(((t % 86400) / 3600))
  m=$(((t % 3600) / 60)); s=$((t % 60))
  (( d > 0 )) && out+="${d}d "
  (( h > 0 )) && out+="${h}h "
  (( m > 0 )) && out+="${m}m "
  if (( s > 0 )) || [[ -z $out ]]; then out+="${s}s"; fi
  echo "$out" | sed 's/  */ /g; s/^ //; s/ $//'
}

ask_yes_no() {
  local prompt=$1 default=${2:-n} hint reply
  if [[ $default == "y" ]]; then hint="[Y/n]"; else hint="[y/N]"; fi
  while true; do
    read -r -p "$prompt $hint " reply || return 1
    reply=${reply,,}
    if [[ -z $reply ]]; then
      [[ $default == "y" ]] && return 0 || return 1
    fi
    case "$reply" in
      y|yes) return 0 ;;
      n|no)  return 1 ;;
      *)     echo "Please type y or n." ;;
    esac
  done
}

require_root() {
  local hint=${1:-}
  if [[ $EUID -ne 0 ]]; then
    err "This command needs administrator (root) privileges."
    if [[ -n $hint ]]; then
      echo "Try: sudo siteblock $hint" >&2
    fi
    exit 1
  fi
}

cmd_help() {
  cat <<EOF
${C_BOLD}siteblock${C_RESET} — block websites permanently or on a timer

${C_BOLD}Usage:${C_RESET}
  sudo siteblock block [domain] [duration]   Temporarily block ANY website
  sudo siteblock unblock [domain]...         Remove a temporary block early
  sudo siteblock add [domain]...             Permanently block website(s)
  siteblock timed                            List active temporary blocks
  siteblock list                             List permanent blocks
  siteblock status                           Show overall blocker status
  siteblock help                             Show this help message

${C_BOLD}Examples:${C_RESET}
  sudo siteblock block youtube.com 6h        Block YouTube for 6 hours
  sudo siteblock block example.com 30m       Block example.com for 30 minutes
  sudo siteblock block reddit.com "2 days"   Block Reddit for 2 days
  sudo siteblock block x.com 1h30m           Block X for 1 hour 30 minutes
  sudo siteblock unblock youtube.com         Unblock YouTube right away
  sudo siteblock add badsite.com             Block permanently (cannot undo via CLI)

${C_BOLD}Tip:${C_RESET} Leave out the arguments (e.g. 'sudo siteblock block') to get guided prompts.
${C_BOLD}Duration formats:${C_RESET} 30m, 6h, 2d, 1h30m, "6 hours", or seconds (e.g. 90).
${C_BOLD}Note:${C_RESET} Permanent blocks can never be timed or unblocked through this tool.
EOF
}

cmd_add() {
  require_root "add $*"
  local -a targets=("$@")
  if ((${#targets[@]} == 0)); then
    if [[ -t 0 && -t 1 ]]; then
      info "Permanent blocks cannot be removed with the siteblock CLI."
      read -r -p "Enter domain(s) to permanently block (space-separated, or Enter to cancel): " input || exit 0
      [[ -n ${input// /} ]] || { info "Cancelled."; exit 0; }
      read -r -a targets <<< "$input"
      if ! ask_yes_no "Permanently block: ${targets[*]}?" "n"; then
        info "Cancelled."
        exit 0
      fi
    else
      err "Please specify at least one domain to permanently block."
      echo "Usage: sudo siteblock add <domain>..." >&2
      echo "Example: sudo siteblock add example.com" >&2
      exit 1
    fi
  fi

  local raw d added=0
  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw (use e.g. example.com)"
      continue
    fi
    if [[ -r $BL ]] && grep -qxF "$d" "$BL"; then
      info "Already permanently blocked: $d"
    else
      echo "$d" >> "$BL"
      ok "Blocked permanently: $d"
      added=$((added + 1))
    fi
  done
  if (( added > 0 )); then
    "$ENFORCE"
  fi
}

cmd_block() {
  require_root "block $*"
  local raw_dom="${1:-}" raw_dur="${2:-}" d dur exp tmp

  if [[ -z $raw_dom ]]; then
    if [[ -t 0 && -t 1 ]]; then
      info "Temporarily block any website (auto-unblocks when the timer ends)."
      read -r -p "Which website do you want to block? (e.g. youtube.com): " raw_dom || exit 0
      raw_dom=${raw_dom//[[:space:]]/}
      [[ -n $raw_dom ]] || { info "Cancelled."; exit 0; }
    else
      err "Missing website and duration."
      echo "Usage: sudo siteblock block <domain> <duration>" >&2
      echo "Example: sudo siteblock block youtube.com 6h" >&2
      exit 1
    fi
  fi

  d=$(normalize "$raw_dom")
  if ! valid_domain "$d"; then
    err "Invalid domain: $raw_dom"
    echo "Example: youtube.com or example.com (URLs like https://youtube.com also work)" >&2
    exit 1
  fi
  if is_permanent "$d"; then
    err "$d is permanently blocked and cannot be time-limited."
    exit 1
  fi

  if [[ -z $raw_dur ]]; then
    if [[ -t 0 && -t 1 ]]; then
      read -r -p "For how long? (e.g. 30m, 6h, 2d, 1h30m): " raw_dur || exit 0
      [[ -n ${raw_dur// /} ]] || { info "Cancelled."; exit 0; }
    else
      err "Missing duration for $d."
      echo "Usage: sudo siteblock block $d <duration>" >&2
      echo "Example: sudo siteblock block $d 2h" >&2
      exit 1
    fi
  fi

  dur=$(parse_duration "$raw_dur") || {
    err "Invalid duration: $raw_dur"
    echo "Try formats like: 30m, 6h, 2d, 1h30m, \"6 hours\", or seconds." >&2
    exit 1
  }
  (( dur > 0 )) || { err "Duration must be greater than zero."; exit 1; }

  exp=$(( $(date +%s) + dur ))
  tmp=$(mktemp "$TIMED.XXXXXX") || { err "Cannot write to $TIMED"; exit 1; }
  if ! (
    exec 9>"$LOCK" || exit 1
    flock -w 5 9 2>/dev/null || true
    : > "$tmp"
    [[ -f $TIMED ]] && awk -v d="$d" '$1 != d' "$TIMED" > "$tmp"
    printf '%s %s\n' "$d" "$exp" >> "$tmp"
    chmod 644 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$TIMED"
  ); then
    rm -f "$tmp"
    err "Failed to record temporary block (is $TIMED writable?)"
    exit 1
  fi
  rm -f "$tmp"
  ok "Blocked $d for $(fmt_secs "$dur") (until $(date -d "@$exp" '+%Y-%m-%d %H:%M'))."
  "$ENFORCE"
}

cmd_unblock() {
  require_root "unblock $*"
  local -a targets=("$@")
  if ((${#targets[@]} == 0)); then
    if [[ -t 0 && -t 1 ]]; then
      echo "Active temporary blocks:"
      cmd_timed
      echo
      read -r -p "Enter domain(s) to unblock (space-separated, or Enter to cancel): " input || exit 0
      [[ -n ${input// /} ]] || { info "Cancelled."; exit 0; }
      read -r -a targets <<< "$input"
    else
      err "Please specify at least one domain to unblock."
      echo "Usage: sudo siteblock unblock <domain>..." >&2
      echo "Run 'siteblock timed' to see active temporary blocks." >&2
      exit 1
    fi
  fi

  local raw d existed tmp changed=0
  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw"
      continue
    fi
    if is_permanent "$d"; then
      err "$d is permanently blocked and cannot be unblocked through this tool."
      continue
    fi
    existed=0
    if [[ -f $TIMED ]] && awk -v d="$d" '$1==d{found=1} END{exit !found}' "$TIMED"; then
      existed=1
    fi
    tmp=$(mktemp "$TIMED.XXXXXX") || { err "Cannot write to $TIMED"; continue; }
    if ! (
      exec 9>"$LOCK" || exit 1
      flock -w 5 9 2>/dev/null || true
      if [[ -f $TIMED ]]; then awk -v d="$d" '$1 != d' "$TIMED" > "$tmp"; else : > "$tmp"; fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$TIMED"
    ); then
      rm -f "$tmp"
      err "Failed to update $TIMED"
      continue
    fi
    rm -f "$tmp"
    if (( existed )); then
      ok "Unblocked: $d"
      changed=$((changed + 1))
    else
      info "No active temporary block found for: $d"
    fi
  done
  if (( changed > 0 )); then
    "$ENFORCE"
  fi
}

cmd_timed() {
  local now exp rem dom count=0
  now=$(date +%s)
  if [[ -f $TIMED ]]; then
    while read -r dom exp _ || [[ -n ${dom:-} ]]; do
      [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
      [[ $exp =~ ^[0-9]+$ ]] || continue
      rem=$(( exp - now ))
      (( rem > 0 )) || continue
      if (( count == 0 )); then
        printf "${C_BOLD}%-32s %-12s %s${C_RESET}\n" "DOMAIN" "TIME LEFT" "UNTIL"
      fi
      printf '%-32s %-12s %s\n' "$dom" "$(fmt_secs "$rem")" "$(date -d "@$exp" '+%Y-%m-%d %H:%M')"
      count=$((count + 1))
    done < "$TIMED"
  fi
  if (( count == 0 )); then
    info "No active temporary blocks. Try: sudo siteblock block youtube.com 1h"
  fi
}

cmd_list() {
  local out=""
  if [[ -r $BL ]]; then
    out=$(grep -vE '^\s*(#|$)' "$BL" || true)
  fi
  if [[ -n $out ]]; then
    printf '%s\n' "$out"
  else
    info "No permanent blocks yet. Try: sudo siteblock add example.com"
  fi
}

cmd_status() {
  printf '%s=== siteblock status ===%s\n\n' "$C_BOLD" "$C_RESET"

  if systemctl is-active --quiet siteblock.timer 2>/dev/null; then
    ok "Timer:    siteblock.timer is active (re-applies rules every 30s)"
  else
    warn "Timer:    siteblock.timer is NOT active (check: systemctl status siteblock.timer)"
  fi

  local perm_count=0
  if [[ -r $BL ]]; then
    perm_count=$(grep -cvE '^\s*(#|$)' "$BL" 2>/dev/null || true)
  fi
  info "Permanent blocks: $perm_count (run 'siteblock list' to view)"

  if iptables -S SITEBLOCK >/dev/null 2>&1; then
    ok "Firewall: SITEBLOCK chain is active (run 'sudo iptables -S SITEBLOCK' for details)"
  else
    info "Firewall: run with sudo to inspect iptables rules, or check if chain exists"
  fi

  echo
  printf '%sTemporary blocks:%s\n' "$C_BOLD" "$C_RESET"
  cmd_timed
}

case "${1:-help}" in
  add)           shift; cmd_add "$@" ;;
  block|temp)    shift; cmd_block "$@" ;;
  unblock|rm)    shift; cmd_unblock "$@" ;;
  list|ls)       cmd_list ;;
  timed|active)  cmd_timed ;;
  social)
    if [[ -r $SOCIAL ]]; then
      info "Note: temporary blocks now work for ANY website, not just this list."
      grep -vE '^\s*(#|$)' "$SOCIAL" || true
    else
      info "No social list found. Temporary blocks work for any website."
    fi
    ;;
  status)        cmd_status ;;
  help|-h|--help) cmd_help ;;
  *)
    err "Unknown command: $1"
    echo "Run 'siteblock help' to see available commands." >&2
    exit 1
    ;;
esac
CLI_EOF

chmod 755 "$ENFORCER" "$CLI"
chattr +i "$ENFORCER" "$CLI" 2>/dev/null || true

echo "Applying rules..."
"$ENFORCER" || true

echo
echo "Done. You can now time-limit ANY website (except permanent blocks):"
echo "  sudo siteblock block youtube.com 6h"
echo "  sudo siteblock block                  # interactive prompts"
echo "  siteblock timed"
echo "  sudo siteblock unblock youtube.com"
echo "  siteblock help"
echo
echo "Permanent blocks in $CONF_DIR/blocklist.txt can never be unblocked."
