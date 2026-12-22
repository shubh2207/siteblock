#!/usr/bin/env bash
# siteblock-install.sh
# Multi-layer website blocker for Linux.
#
# Two kinds of blocks:
#   - Permanent:  /etc/siteblock/blocklist.txt (append-only, never removable via CLI)
#   - Temporary:  any non-permanent website, time-limited (/etc/siteblock/timed.txt)
#
# Layers:
#   - NextDNS client (required on fresh install, cloud denylist)
#   - /etc/hosts entries (immutable)
#   - iptables / ip6tables: force DNS to local resolver, block DoT/DoH/QUIC,
#     block domains by TLS SNI / HTTP Host header
#   - systemd timer that re-applies everything every 30s
#
# Usage:  sudo ./siteblock-install.sh [OPTIONS] <NEXTDNS_PROFILE_ID>
#   -h, --help                 Show this help message and exit
#   -y, --yes                  Non-interactive mode (requires --nextdns or positional profile ID)
#   --nextdns <profile-id>     NextDNS profile ID (required for new installs)
#   --upgrade                  Update enforcer & CLI on an existing install (skips NextDNS/packages)
#
# Then:   sudo siteblock add example.com          # permanent block
#         sudo siteblock block youtube.com 6h     # temporary block (any non-permanent site)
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
step() { printf '\n%s%s%s\n' "$C_BOLD" "$*" "$C_RESET"; }

rerun_cmd() {  # $1 = optional extra args
  local extra=${1:-}
  if [[ ${0:-} == "bash" || ${0:-} == "-bash" || ${0:-} == "sh" ]]; then
    echo "curl -fsSL $INSTALL_URL | sudo bash${extra:+ -s -- $extra}"
  else
    echo "sudo $0${extra:+ $extra}"
  fi
}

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
  --upgrade                 Update enforcer and CLI on an existing install (keeps NextDNS)

Examples:
  curl -fsSL $INSTALL_URL | sudo bash
  curl -fsSL $INSTALL_URL | sudo bash -s -- -y --nextdns abc123
  sudo ./siteblock-install.sh --upgrade

What this installs:
  - Permanent blocklist:  /etc/siteblock/blocklist.txt (append-only)
  - Timed blocklist:      /etc/siteblock/timed.txt (any non-permanent site)
  - Commands:             /usr/local/sbin/siteblock (CLI)
                          /usr/local/sbin/siteblock-enforce (enforcer)
  - Systemd timer:        siteblock.timer (re-applies rules every 30s)
  - Firewall & hosts:     SITEBLOCK iptables/ip6tables chain + /etc/hosts entries
  - Browser policies:     disables DoH & ECH in Firefox/Chrome/Chromium/Brave (best effort)

Re-running this installer is safe and keeps your existing lists and config.
HELP_EOF
}

# ---------- parse arguments ----------
ASSUME_YES=0
UPGRADE=0
PROFILE=""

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
    --upgrade)
      UPGRADE=1
      shift
      ;;
    --nextdns|--profile)
      if [[ $# -lt 2 || -z ${2:-} ]]; then
        err "Missing profile ID after $1."
        exit 1
      fi
      PROFILE="$2"
      shift 2
      ;;
    --)
      shift
      if [[ $# -gt 1 ]]; then
        err "Unexpected extra argument: $2"
        echo "Run '$0 --help' for usage." >&2
        exit 1
      fi
      [[ $# -eq 1 ]] && PROFILE="$1"
      break
      ;;
    -*)
      err "Unknown option: $1"
      echo "Run '$0 --help' for usage." >&2
      exit 1
      ;;
    *)
      if [[ -z $PROFILE ]]; then
        PROFILE="$1"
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
if [[ $ASSUME_YES -eq 0 && -t 1 ]] && { [[ -t 0 ]] || ( : </dev/tty ) 2>/dev/null; }; then
  INTERACTIVE=1
fi

prompt_read() {  # $1 = var name, $2 = prompt string (reads from /dev/tty when piped)
  local _var=$1 _prompt=$2 _val=""
  if [[ -t 0 ]]; then
    read -r -p "$_prompt" _val || return 1
  elif ( : </dev/tty ) 2>/dev/null; then
    read -r -p "$_prompt" _val < /dev/tty || return 1
  else
    return 1
  fi
  printf -v "$_var" '%s' "$_val"
}

ask_yes_no() {  # $1 = prompt, $2 = default (y|n)
  local prompt=$1 default=${2:-n} hint reply
  [[ $default == "y" ]] && hint="[Y/n]" || hint="[y/N]"
  while true; do
    prompt_read reply "$prompt $hint " || return 1
    reply=${reply,,}
    [[ -z $reply ]] && { [[ $default == "y" ]]; return; }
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
  echo "  $(rerun_cmd "${PROFILE:+--nextdns $PROFILE}")"
  exit 1
fi

CONF_DIR=/etc/siteblock
BLOCKLIST=$CONF_DIR/blocklist.txt
TIMED=$CONF_DIR/timed.txt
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

if [[ $UPGRADE -eq 1 && $IS_REINSTALL -eq 0 ]]; then
  err "No existing siteblock installation found to upgrade."
  echo "Run the full installer with a NextDNS profile ID:" >&2
  echo "  $(rerun_cmd "--nextdns <profile-id>")" >&2
  exit 1
fi

# ---------- welcome & confirmation ----------
printf '\n%s========================================%s\n' "$C_CYAN" "$C_RESET"
if [[ $UPGRADE -eq 1 ]]; then
  printf '%s   siteblock — Upgrade%s\n' "$C_BOLD" "$C_RESET"
else
  printf '%s   siteblock — Guided Installer%s\n' "$C_BOLD" "$C_RESET"
fi
printf '%s========================================%s\n\n' "$C_CYAN" "$C_RESET"

if [[ $UPGRADE -eq 0 ]]; then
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
  - Install needed packages (iptables, dig, curl, e2fsprogs)
  - Create config files in /etc/siteblock/
  - Add 'siteblock' and 'siteblock-enforce' to /usr/local/sbin/
  - Enable a systemd timer to re-apply rules every 30 seconds
  - Update /etc/hosts and firewall rules (SITEBLOCK chain)
  - Disable DNS-over-HTTPS and ECH in Firefox/Chrome/Chromium/Brave (best effort)
  - Install and configure NextDNS
INTRO_EOF
  echo

  if [[ $INTERACTIVE -eq 1 ]]; then
    if ! ask_yes_no "Ready to continue with installation?" "y"; then
      echo "Installation cancelled. No changes were made."
      exit 0
    fi

    if [[ -z $PROFILE ]]; then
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
        elif [[ $PROFILE =~ ^[a-zA-Z0-9-]+$ ]]; then
          break
        else
          warn "Profile IDs should contain only letters, numbers, and hyphens (e.g. abc123)."
        fi
      done
    fi
  fi

  # Normalize and validate NextDNS profile for both interactive and CLI modes
  PROFILE=${PROFILE//[[:space:]]/}
  if [[ -z $PROFILE ]]; then
    err "A NextDNS profile ID is required."
    echo "Get a free profile ID at https://nextdns.io, then re-run with:" >&2
    echo "  $(rerun_cmd "--nextdns <profile-id>")" >&2
    exit 1
  fi
  if [[ ! $PROFILE =~ ^[a-zA-Z0-9-]+$ ]]; then
    err "Invalid NextDNS profile ID: $PROFILE"
    echo "Profile IDs should contain only letters, numbers, and hyphens (e.g. abc123)." >&2
    exit 1
  fi
fi

# ---------- 1. dependencies ----------
if [[ $UPGRADE -eq 0 ]]; then
  step "[1/7] Installing required packages..."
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
fi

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
command -v dig >/dev/null 2>&1 || warn "dig not found — BLOCK_IPS=1 IP resolution will be skipped."

# ---------- unlock files if re-running ----------
mkdir -p "$CONF_DIR"
chattr -i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" 2>/dev/null || true
chattr -a "$BLOCKLIST" "$TIMED" 2>/dev/null || true

# ---------- 2. config + blocklist ----------
step "[2/7] Setting up configuration files in $CONF_DIR..."
[[ -f $BLOCKLIST ]] || cat > "$BLOCKLIST" <<'BL_EOF'
# One domain per line, no http://, no www.
# Careful: matching is by substring in the TLS handshake, so a short domain
# like "x.com" would also match "netflix.com" and "fedex.com". Add short
# domains to /etc/siteblock/sni-skip.txt for exact TLS-SNI matching.
BL_EOF

[[ -f $TIMED ]] || : > "$TIMED"
chmod 644 "$TIMED"

[[ -f $SNI_SKIP ]] || cat > "$SNI_SKIP" <<'SNI_EOF'
# Names that must NOT be used as a loose substring in the firewall, because
# they appear inside unrelated domains (x.com is inside netflix.com).
# They are blocked with an exact TLS-SNI match plus subdomain matching instead.
x.com
SNI_EOF
chmod 644 "$SNI_SKIP"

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
step "[3/7] Installing enforcer and CLI..."
cat > "$ENFORCER" <<'ENFORCER_EOF'
#!/usr/bin/env bash
# Re-applies all blocking layers. Run by siteblock.timer.
#
# Two kinds of blocks:
#   blocklist.txt  permanent, append-only. Never removed here.
#   timed.txt      temporary, any non-permanent site, "domain <expiry-epoch>". Pruned here.
#
# Options:
#   --force        Rebuild firewall rules and /etc/hosts even if state hash is unchanged
set -uo pipefail

BLOCKLIST=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
SNI_SKIP_FILE=/etc/siteblock/sni-skip.txt
CONF=/etc/siteblock/siteblock.conf
LOCK=/run/siteblock.lock
STATE=/run/siteblock.state
DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
BLOCK_IPS=0
RESOLVER=1.1.1.1
FORCE=0
[[ ${1:-} == "--force" ]] && FORCE=1
[[ -r $CONF ]] && . "$CONF"

# Well-known public DoH/DoT resolvers (blocked for non-root on TCP 443)
DOH_V4=(1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112
        94.140.14.14 94.140.15.15 208.67.222.222 208.67.220.220
        185.228.168.9 185.228.169.9)
DOH_V6=(2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888
        2001:4860:4860::8844 2620:fe::fe 2620:fe::9
        2a10:50c0::ad1:ff 2a10:50c0::ad2:ff 2620:119:35::35 2620:119:53::53
        2a0d:2a00:1::2 2a0d:2a00:2::2)

modprobe xt_string 2>/dev/null || true
CONNBYTES_OPT=""
if modprobe xt_connbytes 2>/dev/null || grep -qw connbytes /proc/net/ip_tables_matches 2>/dev/null; then
  CONNBYTES_OPT="-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets "
fi

read_list() {  # $1 = file -> normalized valid domains, one per line
  [[ -r $1 ]] || return 0
  tr 'A-Z' 'a-z' < "$1" | sed 's/#.*//; s/[[:space:]]//g' | grep -E "$DOMAIN_RE" || true
}

mapfile -t SNI_SKIP < <(read_list "$SNI_SKIP_FILE")
mapfile -t PERM_DOMAINS < <(read_list "$BLOCKLIST")

is_sni_skip() {  # explicit sni-skip.txt entry, or short first label (<=2 chars, e.g. x.com, fb.com)
  local needle=$1 x first=${1%%.*}
  (( ${#first} <= 2 )) && return 0
  for x in "${SNI_SKIP[@]}"; do [[ $x == "$needle" ]] && return 0; done
  return 1
}

is_permanent() {  # permanent if it equals, or is a subdomain of, a blocklist entry
  local d=$1 p
  for p in "${PERM_DOMAINS[@]}"; do
    [[ $d == "$p" || $d == *".$p" ]] && return 0
  done
  return 1
}

sni_hex() {  # RFC 6066 TLS SNI HostName: name_type(0x00) + 2-byte big-endian len + ASCII name
  local d=$1 i len=${#1} out
  printf -v out '00 %02x %02x' $((len / 256)) $((len % 256))
  for ((i = 0; i < len; i++)); do
    printf -v out '%s %02x' "$out" "'${d:i:1}"
  done
  printf '%s\n' "$out"
}

# ---------- temporary (time-limited) blocks ----------
timed_domains=()
if [[ -f $TIMED ]]; then
  now=$(date +%s)
  exec 9>"$LOCK" 2>/dev/null || true
  locked=0
  flock -w 5 9 2>/dev/null && locked=1
  tmp=""
  if (( locked )); then
    tmp=$(mktemp "$TIMED.XXXXXX" 2>/dev/null) || tmp=""
  fi
  while read -r dom exp _ || [[ -n ${dom:-} ]]; do
    dom=${dom%$'\r'}
    exp=${exp%$'\r'}
    [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
    dom=${dom,,}
    [[ $dom =~ $DOMAIN_RE && $exp =~ ^[0-9]+$ ]] || continue
    (( exp > now )) || continue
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
    ((${#PERM_DOMAINS[@]})) && printf '%s\n' "${PERM_DOMAINS[@]}"
    ((${#timed_domains[@]})) && printf '%s\n' "${timed_domains[@]}"
  } | sort -u
)

# Skip DNS lookups, iptables-restore, and /etc/hosts writes when nothing changed.
state_key=$(
  {
    printf 'v3|%s|%s|%s\n' "$BLOCK_IPS" "$RESOLVER" "$CONNBYTES_OPT"
    printf 'SKIP:%s\n' "${SNI_SKIP[*]-}"
    ((${#DOMAINS[@]})) && printf '%s\n' "${DOMAINS[@]}"
  } | { sha256sum 2>/dev/null || cksum; }
)
if (( FORCE == 0 )) && [[ -r $STATE && $(cat "$STATE") == "$state_key" ]]; then
  v4_ok=0; v6_ok=1; hosts_ok=0
  iptables -C OUTPUT -j SITEBLOCK >/dev/null 2>&1 && v4_ok=1
  if command -v ip6tables >/dev/null 2>&1 && ip6tables -S SITEBLOCK >/dev/null 2>&1; then
    ip6tables -C OUTPUT -j SITEBLOCK >/dev/null 2>&1 || v6_ok=0
  fi
  grep -q '^# BEGIN siteblock$' /etc/hosts 2>/dev/null && hosts_ok=1
  if (( v4_ok && v6_ok && hosts_ok )); then
    exit 0
  fi
fi

resolve() {  # $1 = A|AAAA, $2 = regex for valid answers
  command -v dig >/dev/null 2>&1 || return 0
  local d
  for d in "${DOMAINS[@]}"; do
    dig +short +time=2 +tries=1 @"$RESOLVER" "$d" "$1" "www.$d" "$1" 2>/dev/null
  done | grep -E "$2" | sort -u || true
}

build_rules() {  # $1 = 4 | 6
  local fam=$1 ip d port hx
  local -a doh ips=()
  if [[ $fam == 4 ]]; then
    doh=("${DOH_V4[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve A '^([0-9]{1,3}\.){3}[0-9]{1,3}$')
  else
    doh=("${DOH_V6[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve AAAA '^[0-9a-f:]+:[0-9a-f:]*$')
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
  # Block domains by name inside the first 3 outbound packets (TLS SNI / HTTP Host).
  # Short domains and sni-skip.txt entries use exact RFC 6066 SNI + leading-dot
  # subdomain matching so x.com doesn't hit unrelated domains (netflix.com, fedex.com).
  for d in "${DOMAINS[@]}"; do
    if is_sni_skip "$d"; then
      hx=$(sni_hex "$d")
      echo "-A SITEBLOCK -p tcp --dport 443 ${CONNBYTES_OPT}-m string --hex-string \"|$hx|\" --algo bm -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 443 ${CONNBYTES_OPT}-m string --string \".$d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 80 ${CONNBYTES_OPT}-m string --string \"Host: $d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 80 ${CONNBYTES_OPT}-m string --string \".$d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
    else
      for port in 443 80; do
        echo "-A SITEBLOCK -p tcp --dport $port ${CONNBYTES_OPT}-m string --string $d --algo bm --icase -j REJECT --reject-with tcp-reset"
      done
    fi
  done
  # Optional: block resolved IPs
  for ip in "${ips[@]}"; do
    [[ -n $ip ]] && echo "-A SITEBLOCK -d $ip -j REJECT"
  done
  echo "COMMIT"
}

apply_fw() {  # $1 = iptables bin, $2 = restore bin, $3 = 4|6
  command -v "$1" >/dev/null 2>&1 || return 0
  if ! "$1" -N SITEBLOCK 2>/dev/null && ! "$1" -S SITEBLOCK >/dev/null 2>&1; then
    return 0
  fi
  "$1" -C OUTPUT -j SITEBLOCK 2>/dev/null || "$1" -I OUTPUT 1 -j SITEBLOCK
  local rules
  rules=$(build_rules "$3")
  if ! printf '%s\n' "$rules" | "$2" --noflush 2>/dev/null; then
    if [[ -n $CONNBYTES_OPT ]]; then
      rules=${rules//"$CONNBYTES_OPT"/}
      CONNBYTES_OPT=""
      connbytes_fallback=1
      if printf '%s\n' "$rules" | "$2" --noflush; then
        return 0
      fi
    fi
    echo "siteblock-enforce: $2 failed (is xt_string available?)" >&2
    return 1
  fi
}

update_hosts() {
  [[ -r /etc/hosts ]] || return 1
  local new d
  new=$(mktemp) || return 1
  # Only drop a complete BEGIN/END block; preserve lines if END is missing.
  awk '
    /^# BEGIN siteblock$/ { inblk=1; buf=$0 ORS; next }
    inblk {
      buf=buf $0 ORS
      if (/^# END siteblock$/) { inblk=0; buf="" }
      next
    }
    { print }
    END { if (inblk) printf "%s", buf }
  ' /etc/hosts > "$new"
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

connbytes_fallback=0
fw_ok=1
apply_fw iptables  iptables-restore  4 || fw_ok=0
apply_fw ip6tables ip6tables-restore 6 || fw_ok=0
hosts_ok=1
update_hosts || hosts_ok=0

if (( fw_ok && hosts_ok && ! connbytes_fallback )); then
  printf '%s\n' "$state_key" > "$STATE" 2>/dev/null || true
fi
ENFORCER_EOF

# ---------- 4. CLI helper ----------
cat > "$CLI" <<'CLI_EOF'
#!/usr/bin/env bash
set -uo pipefail

BL=/etc/siteblock/blocklist.txt
TIMED=/etc/siteblock/timed.txt
LOCK=/run/siteblock.lock
ENFORCE=/usr/local/sbin/siteblock-enforce
DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'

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
  local s=${1,,}
  s=${s//[[:space:]]/}
  printf '%s\n' "$s" \
    | sed -E 's#^[a-z][a-z0-9+.-]*://##; s#^[^/@]*@##; s#[/?#].*##; s/:[0-9]*$//; s/^www\.//; s/\.$//'
}

valid_domain() {
  [[ $1 =~ $DOMAIN_RE ]]
}

# A domain is "permanent" if it is, or is a subdomain of, a blocklist entry.
is_permanent() {
  local d=$1 p
  [[ -r $BL ]] || return 1
  while IFS= read -r p || [[ -n ${p:-} ]]; do
    p=${p%%#*}
    p=${p//[[:space:]]/}
    p=${p,,}
    [[ -z $p ]] && continue
    [[ $d == "$p" || $d == *".$p" ]] && return 0
  done < "$BL"
  return 1
}

# Print a duration in seconds. Accepts "6h", "30m", "2d", "1h30m", "6 hours",
# "90" (seconds). Returns non-zero on bad input.
parse_duration() {
  local s=${1,,} total=0 num unit
  s=${s//[[:space:]]/}
  s=${s//hours/h};   s=${s//hour/h}
  s=${s//minutes/m}; s=${s//minute/m}; s=${s//mins/m}; s=${s//min/m}
  s=${s//days/d};    s=${s//day/d}
  s=${s//seconds/s}; s=${s//second/s}; s=${s//secs/s}; s=${s//sec/s}
  [[ -n $s ]] || return 1
  if [[ $s =~ ^[0-9]+$ ]]; then echo "$((10#$s))"; return 0; fi
  while [[ -n $s ]]; do
    if [[ $s =~ ^([0-9]+)([smhd])(.*)$ ]]; then
      num=${BASH_REMATCH[1]}; unit=${BASH_REMATCH[2]}; s=${BASH_REMATCH[3]}
      case $unit in
        s) total=$((total + 10#$num)) ;;
        m) total=$((total + 10#$num * 60)) ;;
        h) total=$((total + 10#$num * 3600)) ;;
        d) total=$((total + 10#$num * 86400)) ;;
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
  printf '%s\n' "${out% }"
}

ask_yes_no() {
  local prompt=$1 default=${2:-n} hint reply
  [[ $default == "y" ]] && hint="[Y/n]" || hint="[y/N]"
  while true; do
    read -r -p "$prompt $hint " reply || return 1
    reply=${reply,,}
    [[ -z $reply ]] && { [[ $default == "y" ]]; return; }
    case "$reply" in
      y|yes) return 0 ;;
      n|no)  return 1 ;;
      *)     echo "Please type y or n." ;;
    esac
  done
}

require_root() {
  local hint=${1:-}
  hint=${hint% }
  if [[ $EUID -ne 0 ]]; then
    err "This command needs administrator (root) privileges."
    [[ -n $hint ]] && echo "Try: sudo siteblock $hint" >&2
    exit 1
  fi
}

# Atomically update $TIMED under lock.
#   timed_update add <domain> <exp>
#   timed_update rm  <domain>...      (prints removed domains, one per line)
timed_update() {
  local mode=$1 tmp
  shift
  tmp=$(mktemp "$TIMED.XXXXXX") || return 1
  exec 9>"$LOCK" || { rm -f "$tmp"; return 1; }
  if ! flock -w 5 9 2>/dev/null; then
    exec 9>&-
    rm -f "$tmp"
    err "Timed blocklist is busy (could not acquire lock). Please try again."
    return 1
  fi

  : > "$tmp"
  if [[ $mode == "add" ]]; then
    local d=$1 exp=$2
    [[ -f $TIMED ]] && awk -v d="$d" 'tolower($1) != d' "$TIMED" > "$tmp"
    printf '%s %s\n' "$d" "$exp" >> "$tmp"
  else
    if [[ -f $TIMED ]]; then
      awk -v targets=" $* " -v out="$tmp" '
        BEGIN { n = split(targets, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") want[a[i]] = 1 }
        {
          k = tolower($1)
          if (k in want) { seen[k] = 1; next }
          print > out
        }
        END { for (k in seen) print k }
      ' "$TIMED"
    fi
  fi

  if ! chmod 644 "$tmp" 2>/dev/null || ! mv -f "$tmp" "$TIMED"; then
    exec 9>&-
    rm -f "$tmp"
    return 1
  fi
  exec 9>&-
}

cmd_help() {
  cat <<EOF
${C_BOLD}siteblock${C_RESET} — block websites permanently or on a timer

${C_BOLD}Usage:${C_RESET}
  sudo siteblock block [--extend|--force] [domain] [duration]
                                             Temporarily block ANY website
  sudo siteblock unblock [domain]...         Remove a temporary block early
  sudo siteblock add [domain]...             Permanently block website(s)
  siteblock timed                            List active temporary blocks
  siteblock list                             List permanent blocks
  siteblock status                           Show overall blocker status
  siteblock help                             Show this help message

${C_BOLD}Examples:${C_RESET}
  sudo siteblock block youtube.com 6h        Block YouTube for 6 hours
  sudo siteblock block --extend youtube.com 2h  Add 2h to an active block
  sudo siteblock block example.com 30m       Block example.com for 30 minutes
  sudo siteblock block reddit.com "2 days"   Block Reddit for 2 days
  sudo siteblock unblock youtube.com         Unblock YouTube right away
  sudo siteblock add badsite.com             Block permanently (cannot undo via CLI)

${C_BOLD}Tip:${C_RESET} Leave out the arguments (e.g. 'sudo siteblock block') to get guided prompts.
${C_BOLD}Duration formats:${C_RESET} 30m, 6h, 2d, 1h30m, "6 hours", or seconds (e.g. 90).
${C_BOLD}Note:${C_RESET} Permanent blocks can never be timed or unblocked through this tool.
EOF
}

warn_short_domain() {
  local d=$1 first=${1%%.*}
  if (( ${#first} <= 2 )); then
    info "Short domain '$d' will automatically use exact SNI + subdomain matching."
  elif (( ${#first} == 3 && ${#d} <= 7 )); then
    warn "Short domain '$d' may match unrelated sites via substring; add it to /etc/siteblock/sni-skip.txt for exact SNI matching."
  fi
}

cmd_add() {
  require_root "add $*"
  local input raw d added=0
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

  local existing=""
  [[ -r $BL ]] && existing=$(tr 'A-Z' 'a-z' < "$BL" | sed 's/#.*//; s/[[:space:]]//g')

  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw (use e.g. example.com)"
      continue
    fi
    if [[ -n $existing ]] && printf '%s\n' "$existing" | grep -qxF "$d"; then
      info "Already permanently blocked: $d"
    else
      echo "$d" >> "$BL"
      existing+=$'\n'"$d"
      ok "Blocked permanently: $d"
      warn_short_domain "$d"
      added=$((added + 1))
    fi
  done
  (( added > 0 )) && "$ENFORCE" --force
}

cmd_block() {
  require_root "block $*"
  local extend=0 force_shorten=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --extend) extend=1; shift ;;
      --force)  force_shorten=1; shift ;;
      --)       shift; break ;;
      *)        break ;;
    esac
  done
  local raw_dom="${1:-}" raw_dur="" d dur now exp existing_exp=0
  (( $# >= 2 )) && { shift; raw_dur="$*"; }

  if [[ -z $raw_dom ]]; then
    if [[ -t 0 && -t 1 ]]; then
      info "Temporarily block any website (auto-unblocks when the timer ends)."
      read -r -p "Which website do you want to block? (e.g. youtube.com): " raw_dom || exit 0
      raw_dom=${raw_dom//[[:space:]]/}
      [[ -n $raw_dom ]] || { info "Cancelled."; exit 0; }
    else
      err "Missing website and duration."
      echo "Usage: sudo siteblock block [--extend|--force] <domain> <duration>" >&2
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

  now=$(date +%s)
  if [[ -f $TIMED ]]; then
    existing_exp=$(awk -v d="$d" 'tolower($1)==d { gsub(/\r/,"",$2); if ($2 ~ /^[0-9]+$/) e=$2 } END { print e+0 }' "$TIMED")
  fi

  if (( existing_exp > now && extend )); then
    exp=$(( existing_exp + dur ))
    dur=$(( exp - now ))
  else
    exp=$(( now + dur ))
    if (( existing_exp > exp && ! force_shorten )); then
      warn "$d is already blocked for $(fmt_secs $((existing_exp - now))) (longer than $(fmt_secs "$dur"))."
      if [[ -t 0 && -t 1 ]]; then
        ask_yes_no "Shorten this block to $(fmt_secs "$dur")?" "n" || { info "Kept existing block."; exit 0; }
      else
        echo "Use --extend to add time, or --force to shorten it." >&2
        exit 1
      fi
    fi
  fi

  if ! timed_update add "$d" "$exp"; then
    err "Failed to record temporary block (is $TIMED writable?)"
    exit 1
  fi
  ok "Blocked $d for $(fmt_secs "$dur") (until $(date -d "@$exp" '+%Y-%m-%d %H:%M'))."
  warn_short_domain "$d"
  "$ENFORCE" --force
}

cmd_unblock() {
  require_root "unblock $*"
  local input raw d removed
  local -a targets=("$@") valid=()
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
    valid+=("$d")
  done
  ((${#valid[@]})) || return 0

  if ! removed=$(timed_update rm "${valid[@]}"); then
    err "Failed to update $TIMED"
    exit 1
  fi

  local changed=0
  for d in "${valid[@]}"; do
    if [[ -n $removed ]] && printf '%s\n' "$removed" | grep -qxF "$d"; then
      ok "Unblocked: $d"
      changed=$((changed + 1))
    else
      info "No active temporary block found for: $d"
    fi
  done
  (( changed > 0 )) && "$ENFORCE" --force
}

cmd_timed() {
  local now exp rem dom count=0
  now=$(date +%s)
  if [[ -f $TIMED ]]; then
    while read -r dom exp _ || [[ -n ${dom:-} ]]; do
      dom=${dom%$'\r'}
      exp=${exp%$'\r'}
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
  [[ -r $BL ]] && out=$(grep -vE '^\s*(#|$)' "$BL" || true)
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
  [[ -r $BL ]] && perm_count=$(grep -cvE '^\s*(#|$)' "$BL" 2>/dev/null || true)
  info "Permanent blocks: $perm_count (run 'siteblock list' to view)"

  if command -v nextdns >/dev/null 2>&1; then
    local nd_state
    nd_state=$(nextdns status 2>/dev/null | head -n1 || true)
    if [[ $nd_state == *running* ]]; then
      ok "NextDNS:  $nd_state"
    else
      warn "NextDNS:  ${nd_state:-not running} (check: nextdns status)"
    fi
  else
    warn "NextDNS:  not installed"
  fi

  if grep -q '^# BEGIN siteblock$' /etc/hosts 2>/dev/null; then
    ok "Hosts:    /etc/hosts block section is active"
  else
    warn "Hosts:    /etc/hosts block section is missing (run: sudo $ENFORCE --force)"
  fi

  if (( EUID == 0 )); then
    if iptables -S SITEBLOCK >/dev/null 2>&1; then
      ok "Firewall: IPv4 SITEBLOCK chain is active"
    else
      warn "Firewall: IPv4 SITEBLOCK chain is NOT loaded (run: sudo $ENFORCE --force)"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
      if ip6tables -S SITEBLOCK >/dev/null 2>&1; then
        ok "Firewall: IPv6 SITEBLOCK chain is active"
      else
        warn "Firewall: IPv6 SITEBLOCK chain is NOT loaded (run: sudo $ENFORCE --force)"
      fi
    fi
  else
    info "Firewall: run 'sudo siteblock status' to check iptables/ip6tables rules"
  fi

  echo
  printf '%sTemporary blocks:%s\n' "$C_BOLD" "$C_RESET"
  cmd_timed
}

case "${1:-help}" in
  add)            shift; cmd_add "$@" ;;
  block|temp)     shift; cmd_block "$@" ;;
  unblock|rm)     shift; cmd_unblock "$@" ;;
  list|ls)        cmd_list ;;
  timed|active)   cmd_timed ;;
  status)         cmd_status ;;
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
if [[ $UPGRADE -eq 0 || ! -f $SVC || ! -f $TMR ]]; then
  step "[4/7] Installing systemd timer (re-applies rules every 30s)..."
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
fi

# ---------- 6. browser DoH policies & NextDNS ----------
if [[ $UPGRADE -eq 0 ]]; then
  step "[5/7] Disabling DNS-over-HTTPS and ECH in browsers (best effort)..."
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
    '{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true},"DisableEncryptedClientHello":true}}'
  for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
    write_policy "$dir/siteblock.json" '{"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}'
  done

  step "[6/7] Installing and configuring NextDNS (profile: $PROFILE)..."
  if ! command -v nextdns >/dev/null 2>&1; then
    nd_script=$(mktemp) || { err "Failed to create temp file for NextDNS installer."; exit 1; }
    if ! curl -fsSL https://nextdns.io/install -o "$nd_script"; then
      rm -f "$nd_script"
      err "Failed to download the NextDNS installer."
      echo "Check your internet connection and try again." >&2
      exit 1
    fi
    if ! sh "$nd_script"; then
      rm -f "$nd_script"
      err "Failed to install the NextDNS client."
      exit 1
    fi
    rm -f "$nd_script"
  else
    info "NextDNS client already installed."
  fi
  if nextdns install -profile "$PROFILE" -report-client-info -auto-activate; then
    ok "NextDNS configured with profile $PROFILE."
  else
    err "Failed to configure NextDNS with profile $PROFILE."
    echo "Double-check your profile ID at https://nextdns.io and re-run the installer." >&2
    exit 1
  fi
fi

# ---------- 7. activate + lock ----------
step "[7/7] Activating rules and locking system files..."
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
if [[ $UPGRADE -eq 0 && $INTERACTIVE -eq 1 && $IS_REINSTALL -eq 0 ]]; then
  echo
  printf '%sOptional quick start%s (press Enter to skip any step)\n' "$C_BOLD" "$C_RESET"
  echo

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

  echo
  info "Time-limited blocks work for ANY website (except permanently blocked ones)."
  prompt_read temp_input "Try a temporary block now? (e.g. youtube.com 1h, or Enter to skip): " || true
  if [[ -n ${temp_input// /} ]]; then
    read -r temp_dom temp_dur <<< "$temp_input"
    if [[ -n ${temp_dom:-} && -n ${temp_dur:-} ]]; then
      "$CLI" block "$temp_dom" "$temp_dur" || warn "Could not add temporary block."
    else
      warn "Expected '<domain> <duration>' (e.g. youtube.com 1h). Skipping — you can run 'sudo siteblock block' later."
    fi
  fi
fi

# ---------- final summary ----------
printf '\n%s========================================%s\n' "$C_GREEN" "$C_RESET"
if [[ $UPGRADE -eq 1 ]]; then
  printf '%s   siteblock has been upgraded!%s\n' "$C_BOLD" "$C_RESET"
else
  printf '%s   siteblock is installed and active!%s\n' "$C_BOLD" "$C_RESET"
fi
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
