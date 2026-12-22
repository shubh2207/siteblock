#!/usr/bin/env bash
# siteblock-install.sh
# Multi-layer website blocker for Linux.
#
# Two kinds of blocks:
#   - Permanent:  /etc/siteblock/blocklist.txt (append-only, never removable via CLI)
#   - Temporary:  social sites only, time-limited (social.txt / timed.txt)
#
# Layers:
#   - NextDNS client (required, cloud denylist)
#   - /etc/hosts entries (immutable)
#   - iptables: force DNS to the local resolver, block DoT/DoH/QUIC,
#     block domains by TLS SNI / HTTP Host header
#   - systemd timer that re-applies everything every 30s
#
# Usage:  sudo ./siteblock-install.sh [OPTIONS] <NEXTDNS_PROFILE_ID>
#   -h, --help                 Show this help message and exit
#   -y, --yes                  Non-interactive mode (requires --nextdns or positional profile ID)
#   --nextdns <profile-id>     NextDNS profile ID (required)
#
# Then:   sudo siteblock add example.com          # permanent block
#         sudo siteblock block youtube.com 6h     # temporary social block
#
# NOTE: Rules exempt root (uid 0) so the NextDNS service can work. Use a
# NON-sudo account day to day, or root can always undo this.

set -euo pipefail

INSTALL_URL="https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh"

main() {
# ---------- formatting helpers (disabled if not a TTY or NO_COLOR is set) ----------
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_GREEN="" C_YELLOW="" C_RED="" C_CYAN=""
fi

info() { printf '%s[i]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
err()  { printf '%s[ERROR]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
step() { printf '\n%s%s%s\n' "$C_BOLD" "$*" "$C_RESET"; }

show_help() {
  cat <<HELP_EOF
siteblock installer — multi-layer website blocker for Linux

Usage:
  curl -fsSL $INSTALL_URL | sudo bash
  curl -fsSL $INSTALL_URL | sudo bash -s -- [OPTIONS] <NEXTDNS_PROFILE_ID>
  sudo ./siteblock-install.sh [OPTIONS] <NEXTDNS_PROFILE_ID>

Options:
  -h, --help                Show this help message and exit
  -y, --yes                 Run without interactive prompts (requires NextDNS profile ID)
  --nextdns <profile-id>    NextDNS profile ID (required; get one at https://nextdns.io)

Examples:
  curl -fsSL $INSTALL_URL | sudo bash
  curl -fsSL $INSTALL_URL | sudo bash -s -- -y --nextdns abc123
  curl -fsSL $INSTALL_URL | sudo bash -s -- --nextdns abc123

What this installs:
  - Permanent blocklist:  /etc/siteblock/blocklist.txt (append-only)
  - Timed blocklist:      /etc/siteblock/timed.txt (any non-permanent site)
  - Commands:             /usr/local/sbin/siteblock (CLI)
                          /usr/local/sbin/siteblock-enforce (enforcer)
  - Systemd timer:        siteblock.timer (re-applies rules every 30s)
  - Firewall & hosts:     SITEBLOCK iptables/ip6tables chain + /etc/hosts entries
  - Browser policies:     disables DoH in Firefox/Chrome/Chromium/Brave (best effort)

Re-running this installer is safe and keeps your existing lists and config.
HELP_EOF
}

# ---------- parse arguments ----------
ASSUME_YES=0
PROFILE=""
PROFILE_SET=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      show_help
      exit 0
      ;;
    -y|--yes|--non-interactive)
      ASSUME_YES=1
      shift
      ;;
    --nextdns|--profile)
      if [[ $# -lt 2 || -z ${2:-} ]]; then
        err "Missing profile ID after $1."
        exit 1
      fi
      PROFILE="$2"
      PROFILE_SET=1
      shift 2
      ;;
    --)
      shift
      if [[ $# -gt 0 ]]; then
        PROFILE="$1"
        PROFILE_SET=1
        shift
      fi
      ;;
    -*)
      err "Unknown option: $1"
      echo "Run '$0 --help' for usage." >&2
      exit 1
      ;;
    *)
      if [[ -z $PROFILE ]]; then
        PROFILE="$1"
        PROFILE_SET=1
        shift
      else
        err "Unexpected extra argument: $1"
        echo "Run '$0 --help' for usage." >&2
        exit 1
      fi
      ;;
  esac
done

INTERACTIVE=0
if [[ $ASSUME_YES -eq 0 && -t 1 && ( -t 0 || -r /dev/tty ) ]]; then
  INTERACTIVE=1
fi

prompt_read() {  # $1 = var name, $2 = prompt string (reads from /dev/tty when piped)
  local _var=$1 _prompt=$2 _val=""
  if [[ -t 0 ]]; then
    read -r -p "$_prompt" _val || return 1
  elif [[ -r /dev/tty ]]; then
    read -r -p "$_prompt" _val < /dev/tty || return 1
  else
    return 1
  fi
  printf -v "$_var" '%s' "$_val"
}

ask_yes_no() {  # $1 = prompt, $2 = default (y|n) -> returns 0 for yes, 1 for no
  local prompt=$1 default=${2:-n} hint reply
  if [[ $default == "y" ]]; then hint="[Y/n]"; else hint="[y/N]"; fi
  while true; do
    prompt_read reply "$prompt $hint " || return 1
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

# ---------- pre-flight checks ----------
if [[ $EUID -ne 0 ]]; then
  err "Administrator (root) privileges are required to install firewall rules and system services."
  echo
  echo "Please re-run with sudo:"
  if [[ ${0:-} == "bash" || ${0:-} == "-bash" || ${0:-} == "sh" ]]; then
    echo "  curl -fsSL $INSTALL_URL | sudo bash${PROFILE:+ -s -- $PROFILE}"
  else
    echo "  sudo $0${PROFILE:+ $PROFILE}"
  fi
  exit 1
fi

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

if ! command -v systemctl >/dev/null 2>&1; then
  err "systemctl was not found."
  echo "siteblock needs systemd to keep blocking rules active every 30 seconds."
  echo "If you are using WSL, make sure systemd is enabled in /etc/wsl.conf."
  exit 1
fi

IS_REINSTALL=0
[[ -f $CLI || -f $BLOCKLIST ]] && IS_REINSTALL=1

# ---------- welcome & confirmation ----------
printf '\n%s========================================%s\n' "$C_CYAN" "$C_RESET"
printf '%s   siteblock — Guided Installer%s\n' "$C_BOLD" "$C_RESET"
printf '%s========================================%s\n\n' "$C_CYAN" "$C_RESET"

if [[ $IS_REINSTALL -eq 1 ]]; then
  info "Existing siteblock installation detected."
  info "Re-running is safe — your blocklist, timed blocks, and config will be kept."
  echo
fi

cat <<'INTRO_EOF'
This tool sets up two kinds of website blocking:
  1. Permanent blocks   (cannot be removed with the CLI — for adult sites)
  2. Temporary blocks   (any website, auto-expires after a timer)

During setup, this installer will:
  - Install needed packages (iptables, dig, curl, chattr)
  - Create config files in /etc/siteblock/
  - Add 'siteblock' and 'siteblock-enforce' to /usr/local/sbin/
  - Enable a systemd timer to re-apply rules every 30 seconds
  - Update /etc/hosts and firewall rules (SITEBLOCK chain)
  - Disable DNS-over-HTTPS in Firefox/Chrome/Chromium/Brave (best effort)
INTRO_EOF
echo

if [[ $INTERACTIVE -eq 1 ]]; then
  if ! ask_yes_no "Ready to continue with installation?" "y"; then
    echo "Installation cancelled. No changes were made."
    exit 0
  fi

  if [[ $PROFILE_SET -eq 0 ]]; then
    echo
    info "A NextDNS profile ID is required (create a free account at https://nextdns.io)."
    while true; do
      prompt_read PROFILE "Enter your NextDNS profile ID: " || {
        err "Installation cancelled — a NextDNS profile ID is required."
        exit 1
      }
      PROFILE=${PROFILE//[[:space:]]/}
      if [[ -z $PROFILE ]]; then
        warn "NextDNS profile ID cannot be empty. Get one free at https://nextdns.io."
        continue
      fi
      if [[ $PROFILE =~ ^[a-zA-Z0-9-]+$ ]]; then
        break
      fi
      warn "Profile IDs should contain only letters, numbers, and hyphens (e.g. abc123)."
    done
  fi
fi

# Enforce NextDNS profile in non-interactive mode too
if [[ -z $PROFILE ]]; then
  err "A NextDNS profile ID is required."
  echo "Get a free profile ID at https://nextdns.io, then re-run with:" >&2
  if [[ ${0:-} == "bash" || ${0:-} == "-bash" || ${0:-} == "sh" ]]; then
    echo "  curl -fsSL $INSTALL_URL | sudo bash -s -- --nextdns <profile-id>" >&2
  else
    echo "  sudo $0 --nextdns <profile-id>" >&2
  fi
  exit 1
fi

# ---------- 1. dependencies ----------
step "[1/6] Installing required packages..."
if command -v apt-get >/dev/null; then
  apt-get update -qq && apt-get install -y iptables dnsutils curl e2fsprogs
  ok "Packages installed via apt."
elif command -v dnf >/dev/null; then
  dnf install -y iptables bind-utils curl e2fsprogs
  ok "Packages installed via dnf."
elif command -v pacman >/dev/null; then
  pacman -Sy --noconfirm --needed iptables bind curl e2fsprogs
  ok "Packages installed via pacman."
else
  warn "Unknown package manager. Please make sure these tools are installed:"
  warn "  iptables, iptables-restore, dig, curl, chattr"
fi

# Check that core tools exist before continuing
missing_tools=()
for tool in iptables iptables-restore curl; do
  command -v "$tool" >/dev/null 2>&1 || missing_tools+=("$tool")
done
if ((${#missing_tools[@]})); then
  err "Missing required command(s): ${missing_tools[*]}"
  echo "Install them with your package manager and re-run this script."
  exit 1
fi
command -v chattr >/dev/null 2>&1 || warn "chattr not found — files will not be locked as immutable/append-only."

# ---------- unlock files if re-running ----------
mkdir -p "$CONF_DIR"
chattr -i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" 2>/dev/null || true
chattr -a "$BLOCKLIST" 2>/dev/null || true
chattr -a "$TIMED" 2>/dev/null || true

# ---------- 2. config + blocklist ----------
step "[2/6] Setting up configuration files in $CONF_DIR..."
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

if [[ ! -f $CONF ]]; then
  cat > "$CONF" <<'CONF_EOF'
# BLOCK_IPS=1 also blocks the IPs the domains resolve to.
# Leave at 0 for sites behind shared CDNs (Cloudflare etc.) or you will
# break unrelated websites.
BLOCK_IPS=0
RESOLVER=1.1.1.1
CONF_EOF
else
  info "Keeping existing $CONF"
fi
ok "Config files ready."

# ---------- 3. enforcer ----------
step "[3/6] Installing enforcer and CLI..."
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

# ---------- 4. CLI helper ----------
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
ok "Installed $ENFORCER and $CLI."

# ---------- 5. systemd ----------
step "[4/6] Installing systemd timer (re-applies rules every 30s)..."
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
ok "Systemd units written."

# ---------- 6. browser DoH policies ----------
step "[5/6] Disabling DNS-over-HTTPS in browsers (best effort)..."
write_policy() {  # $1 = file, $2 = json
  if [[ -e $1 ]]; then
    info "Already exists, leaving untouched: $1"
    return 0
  fi
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "$2" > "$1"
  ok "Wrote $1"
}
write_policy /etc/firefox/policies/policies.json \
  '{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true}}}'
for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
  write_policy "$dir/siteblock.json" '{"DnsOverHttpsMode":"off"}'
done

# ---------- NextDNS (required) ----------
info "Installing NextDNS client (profile: $PROFILE)..."
if ! sh -c "$(curl -fsSL https://nextdns.io/install)"; then
  err "Failed to install the NextDNS client."
  echo "Check your internet connection and try again." >&2
  exit 1
fi
if nextdns install -profile "$PROFILE" -report-client-info -auto-activate; then
  ok "NextDNS configured with profile $PROFILE."
else
  err "Failed to configure NextDNS with profile $PROFILE."
  echo "Double-check your profile ID at https://nextdns.io and re-run the installer." >&2
  exit 1
fi

# ---------- activate + lock ----------
step "[6/6] Activating rules and locking system files..."
systemctl daemon-reload
systemctl enable --now siteblock.timer
"$ENFORCER" || warn "Enforcer reported a warning while applying rules."

chattr +i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" 2>/dev/null || true
chattr +a "$BLOCKLIST" 2>/dev/null || true

# ---------- verify installation ----------
echo
info "Verifying installation..."
if systemctl is-active --quiet siteblock.timer; then
  ok "siteblock.timer is active and running."
else
  warn "siteblock.timer is not active. Check with: systemctl status siteblock.timer"
fi

if iptables -S SITEBLOCK >/dev/null 2>&1; then
  ok "Firewall chain SITEBLOCK is loaded."
else
  warn "Firewall chain SITEBLOCK was not found. Check with: sudo iptables -S SITEBLOCK"
fi

if grep -q '# BEGIN siteblock' /etc/hosts 2>/dev/null; then
  ok "/etc/hosts section is active."
else
  warn "/etc/hosts section was not found."
fi

# ---------- optional guided first-time blocks ----------
if [[ $INTERACTIVE -eq 1 && $IS_REINSTALL -eq 0 ]]; then
  echo
  printf '%sOptional quick start%s (press Enter to skip any step)\n' "$C_BOLD" "$C_RESET"
  echo

  # Permanent block(s)
  info "Permanent blocks cannot be removed with the siteblock CLI (good for adult sites)."
  prompt_read perm_input "Add permanent domain(s) now? (space-separated, e.g. example.com): " || true
  if [[ -n ${perm_input// /} ]]; then
    read -r -a perm_domains <<< "$perm_input"
    if ask_yes_no "Permanently block: ${perm_domains[*]}?" "n"; then
      "$CLI" add "${perm_domains[@]}" || warn "Could not add all domains."
    else
      info "Skipped permanent blocks."
    fi
  fi

  # Temporary block
  echo
  info "Time-limited blocks work for ANY website (except permanently blocked ones)."
  prompt_read temp_input "Try a temporary block now? (e.g. youtube.com 1h, or Enter to skip): " || true
  if [[ -n ${temp_input// /} ]]; then
    read -r temp_dom temp_dur _ <<< "$temp_input"
    if [[ -n ${temp_dom:-} && -n ${temp_dur:-} ]]; then
      "$CLI" block "$temp_dom" "$temp_dur" || warn "Could not add temporary block."
    else
      warn "Expected '<domain> <duration>' (e.g. youtube.com 1h). Skipping — you can run 'sudo siteblock block' later."
    fi
  fi
fi

# ---------- final summary ----------
printf '\n%s========================================%s\n' "$C_GREEN" "$C_RESET"
printf '%s   siteblock is installed and active!%s\n' "$C_BOLD" "$C_RESET"
printf '%s========================================%s\n\n' "$C_GREEN" "$C_RESET"

cat <<EOF
Quick start commands:
  sudo siteblock block youtube.com 6h     Block ANY site temporarily (e.g. 30m, 6h, 2d)
  sudo siteblock block                    Interactive mode (guided prompts)
  sudo siteblock unblock youtube.com      Lift a temporary block early
  sudo siteblock add example.com          Block a site permanently (cannot undo via CLI)
  siteblock timed                         Show active temporary blocks & time remaining
  siteblock list                          Show permanent blocks
  siteblock status                        Check timer, temp blocks, and firewall status
  siteblock help                          Show all commands and examples

Files & tips:
  - Timed blocklist:    $TIMED (any non-permanent website)
  - Permanent list:     $BLOCKLIST (append-only)
  - Use a non-sudo account day to day — anyone with root/sudo can undo these rules.
  - Restart your browser so DNS-over-HTTPS policies take effect.
EOF
}

main "$@"
