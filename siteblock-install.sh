#!/usr/bin/env bash
# siteblock-install.sh
# Multi-layer website blocker for Linux.
#
# Two kinds of blocks:
#   - Permanent:  /etc/siteblock/blocklist.txt (append-only, never removable via CLI)
#   - Temporary:  social sites only, time-limited (social.txt / timed.txt)
#
# Layers:
#   - NextDNS client (optional, cloud denylist)
#   - /etc/hosts entries (immutable)
#   - iptables: force DNS to the local resolver, block DoT/DoH/QUIC,
#     block domains by TLS SNI / HTTP Host header
#   - systemd timer that re-applies everything every 30s
#
# Usage:  sudo ./siteblock-install.sh [NEXTDNS_PROFILE_ID]
# Then:   sudo siteblock add example.com          # permanent block
#         sudo siteblock block youtube.com 6h     # temporary social block
#
# NOTE: Rules exempt root (uid 0) so the NextDNS service can work. Use a
# NON-sudo account day to day, or root can always undo this.

set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0 [nextdns-profile-id]"; exit 1; }

PROFILE="${1:-}"
CONF_DIR=/etc/siteblock
BLOCKLIST=$CONF_DIR/blocklist.txt
TIMED=$CONF_DIR/timed.txt
SOCIAL=$CONF_DIR/social.txt
SNI_SKIP=$CONF_DIR/sni-skip.txt
CONF=$CONF_DIR/siteblock.conf
ENFORCER=/usr/local/sbin/siteblock-enforce
CLI=/usr/local/sbin/siteblock
SVC=/etc/systemd/system/siteblock.service
TMR=/etc/systemd/system/siteblock.timer

# ---------- 1. dependencies ----------
echo "[1/6] Installing dependencies..."
if command -v apt-get >/dev/null; then
  apt-get update -qq && apt-get install -y iptables dnsutils curl e2fsprogs
elif command -v dnf >/dev/null; then
  dnf install -y iptables bind-utils curl e2fsprogs
elif command -v pacman >/dev/null; then
  pacman -Sy --noconfirm --needed iptables bind curl e2fsprogs
else
  echo "Unknown package manager. Make sure iptables, dig, curl, chattr are installed."
fi

# ---------- unlock files if re-running ----------
mkdir -p "$CONF_DIR"
chattr -i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" 2>/dev/null || true
chattr -a "$BLOCKLIST" 2>/dev/null || true
chattr -a "$TIMED" 2>/dev/null || true

# ---------- 2. config + blocklist ----------
echo "[2/6] Writing config..."
[[ -f $BLOCKLIST ]] || cat > "$BLOCKLIST" <<'BL_EOF'
# One domain per line, no http://, no www.
# Careful: matching is by substring in the TLS handshake, so a short domain
# like "x.com" would also match "fedex.com". Use specific, longer domains.
BL_EOF

[[ -f $TIMED ]] || : > "$TIMED"
chmod 644 "$TIMED"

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


cat > "$CONF" <<'CONF_EOF'
# BLOCK_IPS=1 also blocks the IPs the domains resolve to.
# Leave at 0 for sites behind shared CDNs (Cloudflare etc.) or you will
# break unrelated websites.
BLOCK_IPS=0
RESOLVER=1.1.1.1
CONF_EOF

# ---------- 3. enforcer ----------
echo "[3/6] Installing enforcer..."
cat > "$ENFORCER" <<'ENFORCER_EOF'
#!/usr/bin/env bash
# Re-applies all blocking layers. Run by siteblock.timer.
#
# Two kinds of blocks:
#   blocklist.txt  permanent, append-only (adult sites). Never removed here.
#   timed.txt      temporary, SOCIAL-ONLY, "domain <expiry-epoch>". Pruned here.
set -uo pipefail

BLOCKLIST=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
SOCIAL=/etc/siteblock/social.txt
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

mapfile -t SOCIAL_DOMAINS < <(read_list "$SOCIAL")
mapfile -t SNI_SKIP < <(read_list "$SNI_SKIP_FILE")

in_array() {  # $1 = value, remaining args = array members
  local needle=$1 x; shift
  for x in "$@"; do [[ $x == "$needle" ]] && return 0; done
  return 1
}
is_social() { ((${#SOCIAL_DOMAINS[@]})) && in_array "$1" "${SOCIAL_DOMAINS[@]}"; }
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

# ---------- temporary (time-limited) social blocks ----------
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
    # Only social sites may be time-limited; never re-add a permanent block.
    is_social "$dom" || continue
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

# ---------- 4. CLI helper ----------
cat > "$CLI" <<'CLI_EOF'
#!/usr/bin/env bash
BL=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
SOCIAL=/etc/siteblock/social.txt
LOCK=/run/siteblock.lock
ENFORCE=/usr/local/sbin/siteblock-enforce

normalize() {
  echo "$1" | tr 'A-Z' 'a-z' \
    | sed 's#^[a-z][a-z0-9+.-]*://##; s#/.*##; s/^www\.//'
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

# Map a domain to the social base domain it belongs to (e.g. m.youtube.com ->
# youtube.com). Returns non-zero if it is not a social site.
social_base() {
  local d=$1 s
  [[ -r $SOCIAL ]] || return 1
  while read -r s _ || [[ -n ${s:-} ]]; do
    [[ -z ${s:-} || ${s:0:1} == '#' ]] && continue
    s=${s,,}
    [[ $s =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || continue
    if [[ $d == "$s" || $d == *".$s" ]]; then echo "$s"; return 0; fi
  done < "$SOCIAL"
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

require_root() { [[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }; }

cmd_block() {
  require_root
  [[ $# -ge 2 ]] || { echo "Usage: sudo siteblock block <social-domain> <duration>   e.g. 6h"; exit 1; }
  local d base dur exp tmp
  d=$(normalize "$1")
  valid_domain "$d" || { echo "invalid domain: $1"; exit 1; }
  if is_permanent "$d"; then
    echo "refusing: $d is permanently blocked and cannot be time-limited." >&2
    exit 1
  fi
  base=$(social_base "$d") || {
    echo "refusing: $d is not a social site." >&2
    echo "Time-limited blocks apply only to domains listed in $SOCIAL." >&2
    exit 1
  }
  dur=$(parse_duration "$2") || { echo "invalid duration: $2 (use e.g. 30m, 6h, 2d, or seconds)"; exit 1; }
  (( dur > 0 )) || { echo "duration must be greater than zero"; exit 1; }
  exp=$(( $(date +%s) + dur ))
  tmp=$(mktemp "$TIMED.XXXXXX") || { echo "cannot write $TIMED"; exit 1; }
  if ! (
    exec 9>"$LOCK" || exit 1
    flock -w 5 9 2>/dev/null || true
    : > "$tmp"
    [[ -f $TIMED ]] && awk -v d="$base" '$1 != d' "$TIMED" > "$tmp"
    printf '%s %s\n' "$base" "$exp" >> "$tmp"
    chmod 644 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$TIMED"
  ); then
    rm -f "$tmp"
    echo "failed to record temporary block (is $TIMED writable?)" >&2
    exit 1
  fi
  rm -f "$tmp"
  echo "blocked $base for $(fmt_secs "$dur") (until $(date -d "@$exp" '+%Y-%m-%d %H:%M'))"
  "$ENFORCE"
}

cmd_unblock() {
  require_root
  [[ $# -ge 1 ]] || { echo "Usage: sudo siteblock unblock <social-domain>..."; exit 1; }
  local raw d base existed tmp
  for raw in "$@"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then echo "invalid domain: $raw"; continue; fi
    if is_permanent "$d"; then
      echo "refusing: $d is permanently blocked and cannot be unblocked." >&2
      continue
    fi
    base=$(social_base "$d") || {
      echo "refusing: $d is not a social site; only temporary social blocks exist." >&2
      continue
    }
    existed=0
    if [[ -f $TIMED ]] && awk -v d="$base" '$1==d{found=1} END{exit !found}' "$TIMED"; then
      existed=1
    fi
    tmp=$(mktemp "$TIMED.XXXXXX") || { echo "cannot write $TIMED" >&2; continue; }
    if ! (
      exec 9>"$LOCK" || exit 1
      flock -w 5 9 2>/dev/null || true
      if [[ -f $TIMED ]]; then awk -v d="$base" '$1 != d' "$TIMED" > "$tmp"; else : > "$tmp"; fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$TIMED"
    ); then
      rm -f "$tmp"
      echo "failed to update $TIMED" >&2
      continue
    fi
    rm -f "$tmp"
    if (( existed )); then echo "removed temporary block: $base"; else echo "no temporary block for $base"; fi
  done
  "$ENFORCE"
}

cmd_timed() {
  local now exp rem dom
  now=$(date +%s)
  [[ -f $TIMED ]] || return 0
  while read -r dom exp _ || [[ -n ${dom:-} ]]; do
    [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
    [[ $exp =~ ^[0-9]+$ ]] || continue
    rem=$(( exp - now ))
    (( rem > 0 )) || continue
    printf '%-35s %-12s until %s\n' "$dom" "$(fmt_secs "$rem")" "$(date -d "@$exp" '+%Y-%m-%d %H:%M')"
  done < "$TIMED"
}

case "${1:-}" in
  add)
    require_root
    shift
    for raw in "$@"; do
      d=$(normalize "$raw")
      if valid_domain "$d"; then
        grep -qxF "$d" "$BL" || echo "$d" >> "$BL"
        echo "blocked (permanent): $d"
      else
        echo "invalid domain: $raw"
      fi
    done
    "$ENFORCE"
    ;;
  block)   shift; cmd_block "$@" ;;
  unblock) shift; cmd_unblock "$@" ;;
  list)    grep -vE '^\s*(#|$)' "$BL" ;;
  social)  grep -vE '^\s*(#|$)' "$SOCIAL" ;;
  timed)   cmd_timed ;;
  status)
    systemctl status siteblock.timer --no-pager
    echo
    echo "Temporary blocks:"
    cmd_timed
    echo
    iptables -S SITEBLOCK 2>/dev/null | head -25
    ;;
  *)
    cat <<EOF
Usage:
  sudo siteblock add <domain>...              permanently block domain(s) (adult sites)
  sudo siteblock block <domain> <duration>    time-limit a SOCIAL site (e.g. youtube.com 6h)
  sudo siteblock unblock <domain>...          remove a temporary social block
  sudo siteblock timed                        list active temporary blocks
  siteblock social                            list social sites eligible for time limits
  siteblock list                              list permanent blocks
  siteblock status                            show timer, temp blocks and firewall

Permanent blocks can never be unblocked through this tool.
Social allowlist: $SOCIAL
EOF
    ;;
esac
CLI_EOF

chmod 755 "$ENFORCER" "$CLI"

# ---------- 5. systemd ----------
echo "[4/6] Installing systemd units..."
cat > "$SVC" <<'SVC_EOF'
[Unit]
Description=siteblock enforcer
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/siteblock-enforce
SVC_EOF

cat > "$TMR" <<'TMR_EOF'
[Unit]
Description=Re-apply siteblock rules regularly

[Timer]
OnBootSec=10s
OnUnitActiveSec=30s
AccuracySec=1s

[Install]
WantedBy=timers.target
TMR_EOF

# ---------- 6. browser DoH policies ----------
echo "[5/6] Disabling DoH in browsers (best effort)..."
write_policy() {  # $1 = file, $2 = json
  [[ -e $1 ]] && return 0
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "$2" > "$1"
}
write_policy /etc/firefox/policies/policies.json \
  '{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true}}}'
for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
  write_policy "$dir/siteblock.json" '{"DnsOverHttpsMode":"off"}'
done

# ---------- NextDNS ----------
if [[ -n $PROFILE ]]; then
  echo "Installing NextDNS client (profile: $PROFILE)..."
  sh -c "$(curl -sL https://nextdns.io/install)" || true
  nextdns install -profile "$PROFILE" -report-client-info -auto-activate || \
    echo "NextDNS install failed; the other layers still work."
else
  echo "No NextDNS profile given; skipping NextDNS (DNS rules still apply)."
fi

# ---------- activate + lock ----------
echo "[6/6] Activating and locking..."
systemctl daemon-reload
systemctl enable --now siteblock.timer
"$ENFORCER" || true

chattr +i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" 2>/dev/null || true
chattr +a "$BLOCKLIST" 2>/dev/null || true

echo
echo "Done. Permanent block:      sudo siteblock add example.com"
echo "Time-limit a social site:  sudo siteblock block youtube.com 6h"
echo "List temporary blocks:     siteblock timed"
echo "Remove a temp block:       sudo siteblock unblock youtube.com"
echo "Check status with:         siteblock status"
echo "Social allowlist:          /etc/siteblock/social.txt"
echo "Permanent blocks can never be unblocked."
echo "Reminder: use a non-sudo account day to day, or root can undo all of this."
