#!/bin/bash
# firewall.sh — nftables + Fail2Ban with IP access control (whitelist)
# Usage: sudo bash firewall.sh [OPTIONS]
#
# SECURITY MODEL
#   - SSH (--ssh): always open to everyone (prevents lockout)
#   - TCP 80/443: open to everyone by default (--tcp-public adds more)
#   - App ports (--tcp, --udp, --udp-range, --tcp-range): whitelist IPs only
#   - --local-tcp: 127.0.0.1 only
#   - --private-tcp/--private-udp: RFC1918 only (10.0.0.0/8, 172.16.0.0/12,
#     192.168.0.0/16), also mirrored into Fail2Ban's ignoreip when used
#   - Docker: preserved (add table, no global flush; FORWARD: accept)
#   - Empty whitelist = app ports blocked for everyone until manage-fw add <IP>
#
# EXAMPLES  (see --help for the full list)
#   # Asterisk: PJSIP + RTP + AMI reachable from the Docker backend network
#   sudo bash firewall.sh \
#     --tcp 5060 --udp 5060 \
#     --udp-range 10000-20000 \
#     --private-tcp 5038 \
#     --extra-ssh 21122 \
#     --fail2ban \
#     --jail-name asterisk \
#     --jail-ports 5060 \
#     --jail-logpath /var/log/asterisk/messages \
#     --jail-filter /etc/fail2ban/filter.d/asterisk.conf
#
#   # Simple web server
#   sudo bash firewall.sh --tcp 80,443
#
set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly RED='\033[0;31m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

# ── Defaults ──────────────────────────────────────────────────────────────────
CONFIG_DIR="/etc/manage-fw"
CONFIG_FILE="$CONFIG_DIR/config.args"
LOG_FILE="/var/log/manage-fw.log"
SSH_PORT=22
EXTRA_SSH_PORT=""
TCP_PORTS=()
UDP_PORTS=()
TCP_RANGES=()
UDP_RANGES=()
TCP_PUBLIC_PORTS=(80 443)
UDP_PUBLIC_PORTS=()
TCP_PUBLIC_RANGES=()
UDP_PUBLIC_RANGES=()
LOCAL_TCP_PORTS=()
PRIVATE_TCP_PORTS=()
PRIVATE_UDP_PORTS=()
readonly PRIVATE_RANGES="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
readonly PRIVATE_RANGES_SPACE="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"

ENABLE_FAIL2BAN=false
JAIL_NAME="app"
JAIL_PORTS=""
JAIL_LOGPATH=""
JAIL_FILTER_FILE=""
JAIL_MAXRETRY=3
JAIL_FINDTIME=300
JAIL_BANTIME=86400

# ── Help ──────────────────────────────────────────────────────────────────────
usage() {
cat << 'EOF'
USAGE
  sudo bash firewall.sh [OPTIONS]

EXAMPLES
  # Asterisk: PJSIP + RTP + AMI reachable from the Docker backend network +
  # Fail2Ban (172.16.0.0/12 is also protected from ever being banned, since
  # --private-tcp already made nftables trust it)
  sudo bash firewall.sh \
    --tcp 5060 --udp 5060 \
    --udp-range 10000-20000 \
    --private-tcp 5038 \
    --extra-ssh 21122 \
    --fail2ban \
    --jail-name asterisk \
    --jail-ports 5060 \
    --jail-logpath /var/log/asterisk/messages \
    --jail-filter /etc/fail2ban/filter.d/asterisk.conf

  # Simple web server, no whitelist needed (80/443 are public by default)
  sudo bash firewall.sh --tcp 80,443

  # Add a port later without retyping the original command or losing the
  # whitelist / Fail2Ban bans already in place
  sudo bash firewall.sh --update --udp-range 30000-31000

  # Grant/revoke access after setup (nftables + Fail2Ban ignoreip together)
  manage-fw add 203.0.113.50
  manage-fw add 10.0.0.0/24
  manage-fw remove 203.0.113.50

  # Open/close ports after setup, no Docker restart, saved in config.args
  manage-fw port add tcp 5061                  # whitelist IPs only (default)
  manage-fw port add tcp 8443 --public         # open to everyone
  manage-fw port add tcp 5038 --private        # RFC1918 networks only
  manage-fw port add udp 10000-20000           # UDP range, whitelist only
  manage-fw port remove tcp 5061
  manage-fw port list

NETWORK
  --ssh PORT            SSH port (default: 22) — always public, never blocked
  --extra-ssh PORT      Second SSH port (e.g.: 21122) — also always public
  --tcp PORTS           TCP port(s) — comma-separated or repeated flag
                          e.g.: --tcp 80,443  or  --tcp 80 --tcp 443
                          ACCESS: whitelist IPs only
  --tcp-public PORTS    TCP port(s) open to everyone (no whitelist)
                          default: 80, 443 (always added; extra ports append)
                          e.g.: --tcp-public 8080  (adds 8080 to 80/443)
  --udp PORTS           UDP port(s) — same format
                          ACCESS: whitelist IPs only
  --udp-public PORTS    UDP port(s) open to everyone (no whitelist)
                          e.g.: --udp-public 443  (HTTP/3 QUIC)
  --tcp-range N-M       TCP range (e.g.: --tcp-range 8000-9000)
                          ACCESS: whitelist IPs only
  --tcp-range-public N-M  TCP range open to everyone
  --udp-range N-M       UDP range (e.g.: --udp-range 10000-20000)
                          ACCESS: whitelist IPs only
  --udp-range-public N-M  UDP range open to everyone
  --local-tcp PORT      TCP port accessible from 127.0.0.1 only (repeatable)
  --private-tcp PORT    TCP port accessible from private/RFC1918 networks only
                          (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) — repeatable
                          e.g.: backend port reachable from LAN/Docker, never internet
  --private-udp PORT    UDP port, same as --private-tcp (repeatable)

FAIL2BAN  (requires --fail2ban to enable)
  --fail2ban            Install and configure Fail2Ban
  --jail-name NAME      Jail name (default: app)
  --jail-ports PORTS    Protected ports (default: derived from --tcp/--udp)
  --jail-logpath PATH   Log file to monitor (required with --fail2ban)
  --jail-filter FILE    Pre-existing filter .conf (or writes a generic filter)
  --jail-maxretry N     Attempts before ban (default: 3)
  --jail-findtime N     Detection window in seconds (default: 300)
  --jail-bantime N      Ban duration in seconds (default: 86400 = 24h)

  ignoreip is kept in sync automatically, no manual edits needed:
    - every IP from `manage-fw add` is mirrored into ignoreip
    - private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are added
      too, but ONLY if --private-tcp/--private-udp actually opened a port
      to them (so Fail2Ban never trusts more than nftables does)
    - synced on every firewall.sh run AND every manage-fw add/remove,
      across ALL active jails, then `fail2ban-client reload` (no Docker
      restart needed)

OTHER
  --log FILE            Script log file (default: /var/log/manage-fw.log)
  --update              Reapply using the saved config (from the last run)
                          plus any extra flags given — preserves whitelist,
                          fail2ban bans and existing options automatically.
                          e.g.: firewall.sh --update --udp-range 30000-31000
  --replace             Discard the saved config, using only the flags given
                          now. Same effect as choosing "replace" below.
  --no-docker-restart   With --update: apply nftables but do NOT restart Docker
                          (used by `manage-fw port add/remove`). Not saved.
  --reload              Reload the current nftables ruleset only. Does not
                          install packages, rewrite config, or change ports.
  --help                Show this help

INTERACTIVE PROMPT
  If a previous config exists (/etc/manage-fw/config.args) and neither
  --update nor --replace is given, the script asks:
    [1] Add     — merge the new flags into the saved config (keeps old ports)
    [2] Replace — discard the saved config, use only the flags given now
  Running non-interactively (no TTY) without --update/--replace defaults
  to Replace, with a warning.

BACKUP
  Every run backs up the previous /etc/nftables.conf to
  /etc/manage-fw/backups/ before overwriting it, and writes a diff listing
  any ports/IPs that existed there but aren't covered by this run's flags
  (they will be removed unless re-added). Check the warnings in the log,
  or read /etc/manage-fw/backups/diff-<timestamp>.txt.

ACCESS POLICY
  INPUT:    DROP by default
  SSH:      open to everyone (safety — prevents lockout)
  Public:   TCP 80/443 open by default, plus --tcp-public / --udp-public
  App:      --tcp / --udp only IPs added via manage-fw
  Private:  --private-tcp / --private-udp open to RFC1918 networks only
  Fail2Ban: ignoreip always mirrors the above (whitelist + private ranges
            actually in use), never bans what nftables already trusts
  Docker:   tables preserved (add table, no global flush)
  FORWARD:  ACCEPT (Docker requires this)
  OUTPUT:   ACCEPT

manage-fw  (installed at /usr/local/sbin/manage-fw)
  manage-fw add <IP>     Allow IP on app ports (nftables + Fail2Ban)
  manage-fw remove <IP>  Remove IP access
  manage-fw list         List allowed IPs + banned
  manage-fw port add <tcp|udp> <PORT|N-M> [--public|--private|--local]
  manage-fw port remove <tcp|udp> <PORT|N-M>
  manage-fw port list    Ports saved in config.args
  manage-fw reload       Reapply nftables + Fail2Ban and restore Docker

  Supports CIDR: manage-fw add 10.0.0.0/24
  IPv4 only.
EOF
    exit 0
}

# ── Helpers ───────────────────────────────────────────────────────────────────
log()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG_FILE"; }
warn() { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG_FILE"; }
err()  { echo -e "${RED}[x]${NC} $1" >&2; exit 1; }

[[ $EUID -eq 0 ]] || err "Must run as root: sudo bash $0 $*"

reload_firewall() {
    [[ -f /etc/nftables.conf ]] || err "Ruleset not found: /etc/nftables.conf"

    touch "$LOG_FILE"
    log "Reloading nftables ruleset"
    nft -f /etc/nftables.conf >> "$LOG_FILE" 2>&1 || err "Failed to reload nftables rules"

    # Reloading nftables removes Docker's MASQUERADE rules.
    if systemctl is-active --quiet docker 2>/dev/null; then
        warn "Docker detected - restarting to restore NAT rules (MASQUERADE)..."
        systemctl restart docker >> "$LOG_FILE" 2>&1 || warn "Failed to restart Docker"
    fi

    log "nftables ruleset reloaded"
}

if [[ "$#" -eq 1 && "$1" == "--reload" ]]; then
    reload_firewall
    exit 0
fi

append_ports() {
    local -n _arr=$1
    IFS=',' read -ra _parts <<< "$2"
    for p in "${_parts[@]}"; do _arr+=("$p"); done
}

nft_set() {
    local items=("$@")
    [[ ${#items[@]} -eq 1 ]] && echo "${items[0]}" || (IFS=', '; echo "{ ${items[*]} }")
}

# Any IP/CIDR trusted enough to pass the nftables whitelist (private ranges,
# only when --private-tcp/--private-udp actually opened them; plus IPs added
# via manage-fw) must never be banned by Fail2Ban either: otherwise a trusted
# caller that nftables already lets through still gets treated as an attacker.
build_ignoreip() {
    local wl
    wl=$(grep -v '^[[:space:]]*#\|^[[:space:]]*$' /etc/fail2ban/ip.whitelist 2>/dev/null | tr '\n' ' ' || true)
    echo "127.0.0.1/8 ::1 ${PRIVATE_IGNOREIP_SPACE} ${wl}" | tr -s ' ' | sed 's/^ *//;s/ *$//'
}

# Rewrites ignoreip on every jail.d/*.conf (not just the jail this run is
# touching) so the sync also repairs jails created by earlier runs with a
# different --jail-name, then reloads once.
sync_all_jails_ignoreip() {
    command -v fail2ban-client &>/dev/null || return 0
    compgen -G "/etc/fail2ban/jail.d/*.conf" > /dev/null || return 0

    local ignoreip f changed=false
    ignoreip=$(build_ignoreip)
    for f in /etc/fail2ban/jail.d/*.conf; do
        grep -q '^ignoreip' "$f" || continue
        sed -i "s|^ignoreip.*|ignoreip  = ${ignoreip}|" "$f"
        changed=true
    done

    if [[ "$changed" == true ]]; then
        fail2ban-client reload >> "$LOG_FILE" 2>&1 \
            && log "Fail2Ban ignoreip synced across active jails" \
            || warn "Fail2Ban failed to reload"
    fi
}

# Before overwriting /etc/nftables.conf, back it up and warn about ports/IPs
# that were in it but aren't covered by the flags of this run — otherwise a
# manually-added rule (or a config from before this run's flags) silently
# disappears on the next `flush table inet filter`.
BACKUP_DIR="/etc/manage-fw/backups"
backup_and_diff_nftables_conf() {
    local old_conf="/etc/nftables.conf"
    [[ -f "$old_conf" ]] || return 0

    mkdir -p "$BACKUP_DIR"
    local ts backup_file
    ts=$(date +%Y%m%d-%H%M%S)
    backup_file="$BACKUP_DIR/nftables.conf.${ts}.bak"
    cp "$old_conf" "$backup_file"
    log "Previous nftables.conf backed up to $backup_file"

    local old_ports old_ips
    old_ports=$(grep -oE 'dport (\{[^}]*\}|[0-9]+(-[0-9]+)?)' "$old_conf" \
        | grep -oE '[0-9]+(-[0-9]+)?' | sort -un || true)
    old_ips=$(grep -oE 'ip saddr (\{[^}]*\}|[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?)' "$old_conf" \
        | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' \
        | grep -v '^127\.0\.0\.1$' | sort -u || true)

    local new_ports=("$SSH_PORT")
    [[ -n "$EXTRA_SSH_PORT" ]] && new_ports+=("$EXTRA_SSH_PORT")
    new_ports+=(
        "${TCP_PORTS[@]}" "${UDP_PORTS[@]}"
        "${TCP_PUBLIC_PORTS[@]}" "${UDP_PUBLIC_PORTS[@]}"
        "${TCP_RANGES[@]}" "${UDP_RANGES[@]}"
        "${TCP_PUBLIC_RANGES[@]}" "${UDP_PUBLIC_RANGES[@]}"
        "${LOCAL_TCP_PORTS[@]}" "${PRIVATE_TCP_PORTS[@]}" "${PRIVATE_UDP_PORTS[@]}"
    )

    local missing=()
    local p np found
    for p in $old_ports; do
        found=false
        for np in "${new_ports[@]}"; do
            [[ "$p" == "$np" ]] && { found=true; break; }
        done
        [[ "$found" == false ]] && missing+=("$p")
    done

    {
        echo "# Snapshot before overwrite — $(date)"
        echo "# Ports found in the previous nftables.conf but NOT covered by this run's flags:"
        echo "${missing[*]:-(none)}"
        echo "# IP/CIDR literals found in the previous nftables.conf (outside @whitelist, 127.0.0.1):"
        echo "${old_ips:-(none)}"
    } > "$BACKUP_DIR/diff-${ts}.txt"

    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Ports in the OLD nftables.conf not covered by current flags — will be REMOVED: ${missing[*]}"
        warn "Re-add them with matching --tcp/--udp/--tcp-public/etc flags if still needed."
    fi
    if [[ -n "$old_ips" ]]; then
        warn "IP/CIDR literals found in the OLD nftables.conf (outside whitelist): ${old_ips//$'\n'/, }"
    fi
    log "Full diff saved to $BACKUP_DIR/diff-${ts}.txt"
}

# ── Update mode: reuse config saved on a previous run ────────────────────────
UPDATE_MODE=false
REPLACE_MODE=false
NO_DOCKER_RESTART=false
NEW_ARGS=()
for a in "$@"; do
    case "$a" in
        --update)  UPDATE_MODE=true ;;
        --replace) REPLACE_MODE=true ;;
        --no-docker-restart) NO_DOCKER_RESTART=true ;;
        *)         NEW_ARGS+=("$a") ;;
    esac
done

# --help/-h always short-circuits, even if a saved config exists.
for a in "${NEW_ARGS[@]}"; do
    [[ "$a" == "--help" || "$a" == "-h" ]] && usage
done

# A saved config from a previous run exists and the caller didn't say
# explicitly whether to merge (--update) or overwrite (--replace) — ask,
# so a plain re-run never silently drops previously configured ports.
if [[ -f "$CONFIG_FILE" && "$UPDATE_MODE" == false && "$REPLACE_MODE" == false \
        && ${#NEW_ARGS[@]} -gt 0 ]]; then
    if [[ -t 0 ]]; then
        echo -e "${YELLOW}[!]${NC} Existing config found at $CONFIG_FILE"
        echo "    [1] Add     — merge new flags into the saved config (keeps old ports)"
        echo "    [2] Replace — discard the saved config, use only the new flags"
        read -rp "  Choose [1/2]: " CHOICE
        case "$CHOICE" in
            1) UPDATE_MODE=true ;;
            2) REPLACE_MODE=true ;;
            *) err "Invalid choice: $CHOICE" ;;
        esac
    else
        warn "Existing config found at $CONFIG_FILE but running non-interactively — defaulting to replace. Use --update to merge or --replace to silence this warning."
        REPLACE_MODE=true
    fi
fi

if [[ "$UPDATE_MODE" == true ]]; then
    [[ -f "$CONFIG_FILE" ]] || err "No saved config at $CONFIG_FILE — run firewall.sh once without --update first"
    EXTRA_ARGS_STR=""
    [[ ${#NEW_ARGS[@]} -gt 0 ]] && EXTRA_ARGS_STR=$(printf '%q ' "${NEW_ARGS[@]}")
    eval "set -- $(cat "$CONFIG_FILE") $EXTRA_ARGS_STR"
    if [[ ${#NEW_ARGS[@]} -gt 0 ]]; then
        log "Update mode: reusing saved config ($CONFIG_FILE), plus new flags: ${NEW_ARGS[*]}"
    else
        log "Update mode: reusing saved config ($CONFIG_FILE)"
    fi
else
    set -- "${NEW_ARGS[@]}"
fi

# ── Parse args ────────────────────────────────────────────────────────────────
[[ $# -eq 0 ]] && usage

ARGS_SNAPSHOT=("$@")

while [[ $# -gt 0 ]]; do
    case "$1" in
        --help|-h)        usage ;;
        --log)            LOG_FILE="$2";           shift 2 ;;
        --ssh)            SSH_PORT="$2";            shift 2 ;;
        --extra-ssh)      EXTRA_SSH_PORT="$2";      shift 2 ;;
        --tcp)              append_ports TCP_PORTS "$2";        shift 2 ;;
        --tcp-public)       append_ports TCP_PUBLIC_PORTS "$2"; shift 2 ;;
        --udp)              append_ports UDP_PORTS "$2";        shift 2 ;;
        --udp-public)       append_ports UDP_PUBLIC_PORTS "$2"; shift 2 ;;
        --tcp-range)        TCP_RANGES+=("$2");                 shift 2 ;;
        --tcp-range-public) TCP_PUBLIC_RANGES+=("$2");          shift 2 ;;
        --udp-range)        UDP_RANGES+=("$2");                 shift 2 ;;
        --udp-range-public) UDP_PUBLIC_RANGES+=("$2");          shift 2 ;;
        --local-tcp)      LOCAL_TCP_PORTS+=("$2");  shift 2 ;;
        --private-tcp)    PRIVATE_TCP_PORTS+=("$2"); shift 2 ;;
        --private-udp)    PRIVATE_UDP_PORTS+=("$2"); shift 2 ;;
        --fail2ban)       ENABLE_FAIL2BAN=true;     shift ;;
        --jail-name)      JAIL_NAME="$2";            shift 2 ;;
        --jail-ports)     JAIL_PORTS="$2";           shift 2 ;;
        --jail-logpath)   JAIL_LOGPATH="$2";         shift 2 ;;
        --jail-filter)    JAIL_FILTER_FILE="$2";     shift 2 ;;
        --jail-maxretry)  JAIL_MAXRETRY="$2";        shift 2 ;;
        --jail-findtime)  JAIL_FINDTIME="$2";        shift 2 ;;
        --jail-bantime)   JAIL_BANTIME="$2";         shift 2 ;;
        *) err "Unknown argument: $1  (use --help)" ;;
    esac
done

[[ "$ENABLE_FAIL2BAN" == true && -z "$JAIL_LOGPATH" ]] && \
    err "--jail-logpath is required when --fail2ban is active"

# Fail2Ban's ignoreip must mirror nftables exactly: the private ranges are
# only actually trusted by nftables when --private-tcp/--private-udp opened
# them for something, so only whitelist them in Fail2Ban when that's true.
PRIVATE_IGNOREIP_SPACE=""
[[ ${#PRIVATE_TCP_PORTS[@]} -gt 0 || ${#PRIVATE_UDP_PORTS[@]} -gt 0 ]] && \
    PRIVATE_IGNOREIP_SPACE="$PRIVATE_RANGES_SPACE"

# Persist the effective args so `--update` can replay them later without
# the caller having to remember the original invocation.
mkdir -p "$CONFIG_DIR"
printf '%q ' "${ARGS_SNAPSHOT[@]}" > "$CONFIG_FILE"
echo >> "$CONFIG_FILE"
chmod 600 "$CONFIG_FILE"

touch "$LOG_FILE"

echo -e "${CYAN}════════════════════════════════════════════════════════${NC}"
echo -e "  ${BOLD}manage-fw — Firewall Configuration${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════${NC}"

# ── STEP 1: nftables ──────────────────────────────────────────────────────────
log "Installing nftables"

if command -v ufw &>/dev/null; then
    ufw disable >> "$LOG_FILE" 2>&1 || true
    systemctl disable ufw >> "$LOG_FILE" 2>&1 || true
    log "UFW disabled"
fi

DEBIAN_FRONTEND=noninteractive apt-get install -y nftables conntrack >> "$LOG_FILE" 2>&1 \
    || err "Failed to install nftables"

mkdir -p /etc/fail2ban
[[ -f /etc/fail2ban/ip.whitelist ]] || touch /etc/fail2ban/ip.whitelist

# Read existing whitelist to populate the initial set
INITIAL_ELEMENTS=$(grep -v '^[[:space:]]*#\|^[[:space:]]*$' /etc/fail2ban/ip.whitelist 2>/dev/null \
    | tr '\n' ',' | sed 's/,$//' | sed 's/,/, /g' || true)

backup_and_diff_nftables_conf

{
    echo '#!/usr/sbin/nft -f'
    echo ''
    echo '# Recreates only our table — preserves Docker tables'
    echo 'add table inet filter'
    echo 'flush table inet filter'
    echo ''
    echo 'table inet filter {'
    echo ''
    # Named set for IP whitelist — flags interval = supports CIDR
    echo '    set whitelist {'
    echo '        type ipv4_addr'
    echo '        flags interval'
    if [[ -n "$INITIAL_ELEMENTS" ]]; then
        echo "        elements = { ${INITIAL_ELEMENTS} }"
    fi
    echo '    }'
    echo ''
    echo '    chain input {'
    echo '        type filter hook input priority 0; policy drop;'
    echo ''
    echo '        iif "lo" accept'
    echo '        ct state established,related accept'
    echo '        ip protocol icmp accept'
    echo '        ip6 nexthdr ipv6-icmp accept'
    echo ''
    # SSH: always open (prevents lockout)
    if [[ -n "$EXTRA_SSH_PORT" ]]; then
        echo "        tcp dport { ${SSH_PORT}, ${EXTRA_SSH_PORT} } accept"
    else
        echo "        tcp dport ${SSH_PORT} accept"
    fi
    echo ''
    # Public ports: open to everyone
    if [[ ${#TCP_PUBLIC_PORTS[@]} -gt 0 ]]; then
        echo "        tcp dport $(nft_set "${TCP_PUBLIC_PORTS[@]}") accept"
    fi
    if [[ ${#UDP_PUBLIC_PORTS[@]} -gt 0 ]]; then
        echo "        udp dport $(nft_set "${UDP_PUBLIC_PORTS[@]}") accept"
    fi
    for r in "${TCP_PUBLIC_RANGES[@]}"; do
        echo "        tcp dport ${r} accept"
    done
    for r in "${UDP_PUBLIC_RANGES[@]}"; do
        echo "        udp dport ${r} accept"
    done
    # App ports: whitelist only
    if [[ ${#TCP_PORTS[@]} -gt 0 ]]; then
        echo "        ip saddr @whitelist tcp dport $(nft_set "${TCP_PORTS[@]}") accept"
    fi
    if [[ ${#UDP_PORTS[@]} -gt 0 ]]; then
        echo "        ip saddr @whitelist udp dport $(nft_set "${UDP_PORTS[@]}") accept"
    fi
    for r in "${TCP_RANGES[@]}"; do
        echo "        ip saddr @whitelist tcp dport ${r} accept"
    done
    for r in "${UDP_RANGES[@]}"; do
        echo "        ip saddr @whitelist udp dport ${r} accept"
    done
    # Local ports: 127.0.0.1 only
    for p in "${LOCAL_TCP_PORTS[@]}"; do
        echo "        ip saddr 127.0.0.1 tcp dport ${p} accept"
    done
    # Private ports: RFC1918 networks only (LAN/Docker, never internet-facing)
    for p in "${PRIVATE_TCP_PORTS[@]}"; do
        echo "        ip saddr { ${PRIVATE_RANGES} } tcp dport ${p} accept"
    done
    for p in "${PRIVATE_UDP_PORTS[@]}"; do
        echo "        ip saddr { ${PRIVATE_RANGES} } udp dport ${p} accept"
    done
    echo '    }'
    echo ''
    echo '    chain forward {'
    echo '        type filter hook forward priority 0; policy accept;'
    echo '    }'
    echo ''
    echo '    chain output {'
    echo '        type filter hook output priority 0; policy accept;'
    echo '    }'
    echo '}'
} > /etc/nftables.conf

nft -f /etc/nftables.conf >> "$LOG_FILE" 2>&1 || err "Failed to apply nftables rules"
systemctl enable nftables >> "$LOG_FILE" 2>&1 || true
log "nftables configured — app ports restricted to whitelist"

# Docker loses MASQUERADE rules when nftables is reloaded
if [[ "$NO_DOCKER_RESTART" == true ]]; then
    log "Docker restart skipped (--no-docker-restart)"
elif systemctl is-active --quiet docker 2>/dev/null; then
    warn "Docker detected — restarting to restore NAT rules (MASQUERADE)..."
    systemctl restart docker >> "$LOG_FILE" 2>&1 || warn "Failed to restart Docker"
    log "Docker restarted — MASQUERADE rules restored"
fi

# `systemctl restart nftables` flushes Docker's dynamically-created NAT rules.
# Restore Docker automatically after every nftables service restart (covers
# --reload/manage-fw reload at runtime).
#
# On BOOT this alone isn't enough: without an explicit ordering, systemd
# starts nftables.service and docker.service in parallel, so on some boots
# Docker comes up first, creates its chains, and only then does nftables
# apply "flush table inet filter" + recreate — leaving Docker's chains torn
# down and racing the ExecStartPost restart. "Before=docker.service" forces
# nftables to always finish applying the ruleset before Docker starts, so
# Docker never has to be "restored" on boot in the first place.
mkdir -p /etc/systemd/system/nftables.service.d
cat > /etc/systemd/system/nftables.service.d/docker-restore.conf << 'EOF'
[Unit]
Before=docker.service

[Service]
ExecStartPost=-/usr/bin/systemctl try-restart docker
EOF
systemctl daemon-reload >> "$LOG_FILE" 2>&1 || warn "Failed to reload systemd daemon"
log "nftables Docker restore drop-in configured (ordered before docker.service)"

# ── STEP 2: Fail2Ban (optional) ───────────────────────────────────────────────
if [[ "$ENABLE_FAIL2BAN" == true ]]; then
    log "Configuring Fail2Ban"

    DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban >> "$LOG_FILE" 2>&1 \
        || warn "Fail2Ban not installed"

    mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d /etc/fail2ban/action.d

    # FIX: the stock nftables-allports action only blocks TCP (meta l4proto tcp),
    # ignoring UDP even with protocol=udp,tcp in the jail. Own action: blocks by
    # IP with no protocol restriction.
    if [[ -n "$EXTRA_SSH_PORT" ]]; then
        SSH_EXEMPT_SET="{ ${SSH_PORT}, ${EXTRA_SSH_PORT} }"
    else
        SSH_EXEMPT_SET="${SSH_PORT}"
    fi
    # This chain hooks at "filter - 1" — it runs BEFORE the main inet filter
    # chain, so its drop rule bypasses the "SSH always accept" rule there.
    # Without this exemption, a ban on this jail (e.g.: your own IP shares a
    # NAT/VPN with an offending client) blocks SSH too, locking you out.
    cat > "/etc/fail2ban/action.d/nftables-${JAIL_NAME}.conf" << EOF
[Definition]
actionstart = nft add table inet f2b-<name>
              nft add set inet f2b-<name> addr-set-<name> { type ipv4_addr\; }
              nft add chain inet f2b-<name> f2b-chain { type filter hook input priority filter - 1\; }
              nft insert rule inet f2b-<name> f2b-chain tcp dport ${SSH_EXEMPT_SET} accept
              nft add rule inet f2b-<name> f2b-chain ip saddr @addr-set-<name> drop

actionstop = nft delete table inet f2b-<name>

actioncheck = nft list table inet f2b-<name> >/dev/null 2>&1

actionban = nft add element inet f2b-<name> addr-set-<name> { <ip> }

actionunban = nft delete element inet f2b-<name> addr-set-<name> { <ip> }

[Init]
name = default
EOF

    if [[ -n "$JAIL_FILTER_FILE" ]]; then
        [[ -f "$JAIL_FILTER_FILE" ]] || err "Filter not found: $JAIL_FILTER_FILE"
        cp "$JAIL_FILTER_FILE" "/etc/fail2ban/filter.d/${JAIL_NAME}.conf"
        log "Filter copied from $JAIL_FILTER_FILE"
    else
        cat > "/etc/fail2ban/filter.d/${JAIL_NAME}.conf" << 'EOF'
[Definition]
failregex = authentication failure.*rhost=<HOST>
            Failed .* from <HOST>
            Invalid user .* from <HOST>

ignoreregex =
EOF
        warn "Generic filter written — adjust /etc/fail2ban/filter.d/${JAIL_NAME}.conf"
    fi

    if [[ -z "$JAIL_PORTS" ]]; then
        ALL_PORTS=("${TCP_PORTS[@]}" "${UDP_PORTS[@]}")
        [[ ${#ALL_PORTS[@]} -gt 0 ]] \
            && JAIL_PORTS=$(IFS=','; echo "${ALL_PORTS[*]}") \
            || JAIL_PORTS="0:65535"
    fi

    cat > "/etc/fail2ban/jail.d/${JAIL_NAME}.conf" << EOF
[${JAIL_NAME}]
enabled   = true
port      = ${JAIL_PORTS}
protocol  = udp,tcp
filter    = ${JAIL_NAME}
logpath   = ${JAIL_LOGPATH}
maxretry  = ${JAIL_MAXRETRY}
findtime  = ${JAIL_FINDTIME}
bantime   = ${JAIL_BANTIME}
ignoreip  = $(build_ignoreip)
action    = nftables-${JAIL_NAME}[name=${JAIL_NAME}]
EOF

    systemctl enable fail2ban >> "$LOG_FILE" 2>&1 || true
    systemctl restart fail2ban >> "$LOG_FILE" 2>&1 || warn "Fail2Ban failed to restart"

    sleep 2
    while IFS= read -r ip; do
        [[ "$ip" =~ ^#|^$ ]] && continue
        fail2ban-client set "${JAIL_NAME}" unbanip "$ip" >> "$LOG_FILE" 2>&1 || true
    done < /etc/fail2ban/ip.whitelist

    # Fixes up any OTHER jail.d/*.conf left over from a previous run with a
    # different --jail-name: otherwise only the jail configured just now
    # gets the private ranges in ignoreip.
    sync_all_jails_ignoreip
    log "Fail2Ban active — jail: ${JAIL_NAME}"
fi

# ── STEP 3: manage-fw ─────────────────────────────────────────────────────────
log "Installing manage-fw"

# manage-fw port add/remove re-run this script; keep a stable copy (the repo
# clone used for the first install may not exist later).
FW_LIB_DIR="/usr/local/lib/manage-fw"
if [[ -f "${BASH_SOURCE[0]}" ]]; then
    mkdir -p "$FW_LIB_DIR"
    [[ "$(readlink -f "${BASH_SOURCE[0]}")" == "$FW_LIB_DIR/firewall.sh" ]] \
        || install -m 755 "${BASH_SOURCE[0]}" "$FW_LIB_DIR/firewall.sh"
fi

JAIL_NAME_SAVED="$JAIL_NAME"
ENABLE_F2B_SAVED="$ENABLE_FAIL2BAN"

cat > /usr/local/sbin/manage-fw << MANAGE_FW_EOF
#!/bin/bash
# manage-fw — manages IP whitelist in nftables + Fail2Ban
# Usage: manage-fw {add|remove|list} [IP[/CIDR]]

set -euo pipefail

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

WHITELIST="/etc/fail2ban/ip.whitelist"
NFT_CONF="/etc/nftables.conf"
JAIL_CONF="/etc/fail2ban/jail.d/${JAIL_NAME_SAVED}.conf"
JAIL_NAME="${JAIL_NAME_SAVED}"
FAIL2BAN="${ENABLE_F2B_SAVED}"

log()  { echo -e "\${GREEN}[+]\${NC} \$1"; }
warn() { echo -e "\${YELLOW}[!]\${NC} \$1"; }
err()  { echo -e "\${RED}[x]\${NC} \$1" >&2; exit 1; }

[[ \$EUID -eq 0 ]] || err "Must run as root: sudo manage-fw \$*"

validate_ip() {
    local ip=\$1
    # Accepts IPv4 with or without CIDR
    [[ \$ip =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?\$ ]] || return 1
    local base; base=\$(cut -d/ -f1 <<< "\$ip")
    IFS='.' read -ra A <<< "\$base"
    for i in "\${A[@]}"; do [[ \$i -le 255 ]] || return 1; done
    return 0
}

# Keeps /etc/nftables.conf in sync on disk (for persistence across reboot).
# Does NOT call nft -f: the caller already updates the live kernel set with
# nft add/delete element, so no reload is needed. A full nft -f re-applies
# the whole file (flush + recreate table inet filter), which drops Docker's
# MASQUERADE/NAT rules — see firewall.sh's own STEP 1 comment. Avoiding the
# reload here means manage-fw add/remove never disrupts container networking.
rebuild_nft_whitelist() {
    local elements
    elements=\$(grep -v '^[[:space:]]*#\|^[[:space:]]*\$' "\$WHITELIST" 2>/dev/null \
        | tr '\n' ',' | sed 's/,\$//' | sed 's/,/, /g' || true)

    # Remove existing elements line inside the set whitelist block
    sed -i '/set whitelist {/,/^    }/{/elements = {/d}' "\$NFT_CONF"

    # Insert elements line after flags interval if there are IPs
    if [[ -n "\$elements" ]]; then
        sed -i "/flags interval/a\\        elements = { \${elements} }" "\$NFT_CONF"
    fi
}

# Persists ignoreip on every jail.d/*.conf (survives restart). With "add|del IP"
# also applies it at runtime via addignoreip/delignoreip: no reload, bans kept.
# Without args (or if runtime fails) falls back to a full reload.
reload_fail2ban() {
    local action="\${1:-}" target="\${2:-}"
    [[ "\$FAIL2BAN" != true ]] && return 0
    command -v fail2ban-client &>/dev/null || return 0
    compgen -G "/etc/fail2ban/jail.d/*.conf" > /dev/null || return 0

    local wl ignoreip f jail changed=false need_reload=false
    wl=\$(grep -v '^[[:space:]]*#\|^[[:space:]]*\$' "\$WHITELIST" 2>/dev/null | tr '\n' ' ' || true)
    ignoreip=\$(echo "127.0.0.1/8 ::1 ${PRIVATE_IGNOREIP_SPACE} \${wl}" | tr -s ' ' | sed 's/^ *//;s/ *\$//')
    for f in /etc/fail2ban/jail.d/*.conf; do
        grep -q '^ignoreip' "\$f" || continue
        sed -i "s|^ignoreip.*|ignoreip  = \${ignoreip}|" "\$f"
        changed=true
        if [[ -n "\$action" ]]; then
            jail=\$(sed -n 's/^\[\(.*\)\]\$/\1/p' "\$f" | head -1)
            fail2ban-client set "\$jail" "\${action}ignoreip" "\$target" &>/dev/null || need_reload=true
        fi
    done
    [[ "\$changed" == true ]] || return 0
    if [[ -z "\$action" || "\$need_reload" == true ]]; then
        fail2ban-client reload &>/dev/null && log "Fail2Ban reloaded" || warn "Fail2Ban failed to reload"
    else
        log "Fail2Ban ignoreip updated live (no reload)"
    fi
}

cmd_add() {
    local ip=\$1
    validate_ip "\$ip" || err "Invalid IP: \$ip  (e.g.: 1.2.3.4 or 10.0.0.0/24)"

    if grep -qxF "\$ip" "\$WHITELIST" 2>/dev/null; then
        warn "\$ip is already in the whitelist"
    else
        echo "\$ip" >> "\$WHITELIST"
        log "\$ip added"
    fi

    # Update nftables live + conf
    nft add element inet filter whitelist { \$ip } 2>/dev/null || true
    rebuild_nft_whitelist

    # Fail2Ban: unban and update ignoreip
    reload_fail2ban add "\$ip"
    if [[ "\$FAIL2BAN" == true ]] && command -v fail2ban-client &>/dev/null; then
        fail2ban-client set "\$JAIL_NAME" unbanip "\$ip" &>/dev/null || true
    fi

    echo ""
    echo -e "\${GREEN}✓ \$ip allowed — access to app ports granted\${NC}"
}

cmd_remove() {
    local ip=\$1
    validate_ip "\$ip" || err "Invalid IP: \$ip"

    if grep -qxF "\$ip" "\$WHITELIST" 2>/dev/null; then
        sed -i "\\|^\${ip}\$|d" "\$WHITELIST"
        log "\$ip removed"
    else
        warn "\$ip is not in the whitelist"
        return 0
    fi

    # Update nftables live + conf
    nft delete element inet filter whitelist { \$ip } 2>/dev/null || true
    rebuild_nft_whitelist

    reload_fail2ban del "\$ip"

    # Without this, already-established UDP connections (conntrack ASSURED) keep
    # passing through "ct state established,related accept" even after the IP
    # leaves the whitelist
    if command -v conntrack &>/dev/null; then
        conntrack -D -s "\$ip" &>/dev/null || true
        conntrack -D -d "\$ip" &>/dev/null || true
        log "Conntrack cleared for \$ip"
    fi

    echo ""
    echo -e "\${GREEN}✓ \$ip removed — access blocked\${NC}"
}

cmd_reload() {
    [[ -f "\$NFT_CONF" ]] || err "Ruleset not found: \$NFT_CONF"

    nft -f "\$NFT_CONF" &>/dev/null && log "nftables reloaded" || err "Failed to reload nftables"
    reload_fail2ban

    if systemctl is-active --quiet docker 2>/dev/null; then
        systemctl try-restart docker &>/dev/null || warn "Failed to restart Docker"
        log "Docker restored"
    fi

    echo ""
    echo -e "\${GREEN}✓ nftables and Fail2Ban reloaded\${NC}"
}

cmd_list() {
    echo ""
    echo -e "\${CYAN}══════════════════════════════════════════\${NC}"
    echo -e "  \${BOLD}Whitelist — IPs with access granted\${NC}"
    echo -e "\${CYAN}══════════════════════════════════════════\${NC}"

    if [[ ! -f "\$WHITELIST" ]] || ! grep -qv '^[[:space:]]*#\|^[[:space:]]*\$' "\$WHITELIST" 2>/dev/null; then
        echo -e "  \${YELLOW}(empty — app ports blocked for everyone)\${NC}"
    else
        grep -v '^[[:space:]]*#\|^[[:space:]]*\$' "\$WHITELIST" | while read -r ip; do
            echo -e "  \${GREEN}●\${NC} \$ip"
        done
    fi

    # Confirm what nftables has in memory
    echo ""
    echo -e "\${CYAN}  Current nftables set:\${NC}"
    nft list set inet filter whitelist 2>/dev/null \
        | grep -E 'elements|^}' \
        | sed 's/^/    /' \
        || echo -e "  \${YELLOW}  (set not found — run firewall.sh)\${NC}"

    if [[ "\$FAIL2BAN" == true ]] && command -v fail2ban-client &>/dev/null; then
        echo ""
        echo -e "\${CYAN}  Currently banned (jail: \$JAIL_NAME):\${NC}"
        banned=\$(fail2ban-client status "\$JAIL_NAME" 2>/dev/null \
            | grep "Banned IP" | cut -d: -f2 | tr ' ' '\n' | grep -v '^\$' || true)
        if [[ -z "\$banned" ]]; then
            echo -e "    \${GREEN}(none)\${NC}"
        else
            echo "\$banned" | while read -r ip; do
                echo -e "    \${RED}✗\${NC} \$ip"
            done
        fi
    fi
    echo ""
}

MANAGE_FW_EOF

# Second part is a quoted heredoc: no escaping needed, nothing expands at install time.
cat >> /usr/local/sbin/manage-fw << 'MANAGE_FW_PORTS_EOF'

# ── Ports (persisted in config.args, applied without restarting Docker) ──────
CONFIG_FILE="/etc/manage-fw/config.args"
FW_SCRIPT="/usr/local/lib/manage-fw/firewall.sh"
PORT_FLAGS_RE='^--(tcp|udp|tcp-public|udp-public|tcp-range|udp-range|tcp-range-public|udp-range-public|local-tcp|private-tcp|private-udp)$'

# flag -> "proto access"
flag_info() {
    case "$1" in
        --tcp|--tcp-range)                 echo "tcp whitelist" ;;
        --udp|--udp-range)                 echo "udp whitelist" ;;
        --tcp-public|--tcp-range-public)   echo "tcp public" ;;
        --udp-public|--udp-range-public)   echo "udp public" ;;
        --private-tcp)                     echo "tcp private" ;;
        --private-udp)                     echo "udp private" ;;
        --local-tcp)                       echo "tcp local" ;;
    esac
}

# proto scope kind(port|range) -> firewall.sh flag
port_flag() {
    case "$3:$2" in
        port:whitelist)  echo "--$1" ;;
        port:public)     echo "--$1-public" ;;
        port:private)    echo "--private-$1" ;;
        port:local)      [[ $1 == tcp ]] && echo "--local-tcp" || return 1 ;;
        range:whitelist) echo "--$1-range" ;;
        range:public)    echo "--$1-range-public" ;;
        *) return 1 ;;
    esac
}

validate_port() {
    local v=$1 a b
    if [[ $v =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]]; then
        a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
        (( a >= 1 && b <= 65535 && a < b ))
    elif [[ $v =~ ^[0-9]{1,5}$ ]]; then
        (( v >= 1 && v <= 65535 ))
    else
        return 1
    fi
}

load_cfg() {
    [[ -f "$CONFIG_FILE" ]] || err "No saved config at $CONFIG_FILE: run firewall.sh once first"
    CFG=()
    eval "CFG=( $(cat "$CONFIG_FILE") )"
}

# Apply: re-run firewall.sh with the saved config, keeping Docker untouched
apply_ports() {
    [[ -x "$FW_SCRIPT" ]] || err "$FW_SCRIPT not found: re-run firewall.sh once to install it"
    "$FW_SCRIPT" --update --no-docker-restart "$@"
}

# Prints "flag<TAB>value" for every port entry saved in config.args (commas split)
port_entries() {
    local i=0 a v p
    while (( i < ${#CFG[@]} )); do
        a=${CFG[i]}
        if [[ $a =~ $PORT_FLAGS_RE ]]; then
            v=${CFG[i+1]:-}; i=$((i+2))
            IFS=',' read -ra _p <<< "$v"
            for p in "${_p[@]}"; do printf '%s\t%s\n' "$a" "$p"; done
        else
            [[ $a == --fail2ban ]] && i=$((i+1)) || i=$((i+2))
        fi
    done
}

cmd_port_list() {
    load_cfg
    echo ""
    echo -e "${CYAN}══════════════════════════════════════════${NC}"
    echo -e "  ${BOLD}Ports (saved in $CONFIG_FILE)${NC}"
    echo -e "${CYAN}══════════════════════════════════════════${NC}"
    printf "  ${BOLD}%-6s %-14s %s${NC}\n" PROTO PORT ACCESS
    local flag port info proto access found=false
    while IFS=$'\t' read -r flag port; do
        info=$(flag_info "$flag"); proto=${info% *}; access=${info#* }
        printf "  %-6s %-14s %s\n" "$proto" "$port" "$access"
        found=true
    done < <(port_entries)
    [[ $found == true ]] || echo -e "  ${YELLOW}(none)${NC}"
    echo ""
    echo "  tcp 80,443 are always public (default). SSH is always open."
    echo ""
}

cmd_port_add() {
    local proto=${1:-} port=${2:-} scope=whitelist kind=port flag a
    [[ $proto == tcp || $proto == udp ]] || err "Usage: manage-fw port add <tcp|udp> <PORT|N-M> [--public|--private|--local]"
    validate_port "$port" || err "Invalid port or range: '$port' (1-65535, or N-M)"
    shift 2 || true
    for a in "$@"; do
        case "$a" in
            --public)  scope=public ;;
            --private) scope=private ;;
            --local)   scope=local ;;
            *) err "Unknown option: $a (use --public, --private or --local)" ;;
        esac
    done
    [[ $port == *-* ]] && kind=range
    flag=$(port_flag "$proto" "$scope" "$kind") \
        || err "$scope is not supported for $proto ${kind}s (local is tcp only; ranges: whitelist or public)"

    load_cfg
    if port_entries | grep -qxF -- "$flag"$'\t'"$port"; then
        warn "$proto/$port ($scope) is already configured"
        return 0
    fi

    log "Adding $proto/$port ($scope), Docker will NOT be restarted"
    apply_ports "$flag" "$port" || err "Failed to apply: config.args was updated only if firewall.sh got past parsing; check /var/log/manage-fw.log"

    echo ""
    echo -e "${GREEN}✓ $proto/$port opened ($scope)${NC}"
    [[ $scope == whitelist ]] && echo -e "  ${YELLOW}Only whitelisted IPs reach it:${NC} manage-fw add <IP>"
    return 0
}

cmd_port_remove() {
    local proto=${1:-} port=${2:-}
    [[ $proto == tcp || $proto == udp ]] || err "Usage: manage-fw port remove <tcp|udp> <PORT|N-M>"
    validate_port "$port" || err "Invalid port or range: '$port'"

    load_cfg
    local out=() i=0 a v p info removed=false keep=()
    while (( i < ${#CFG[@]} )); do
        a=${CFG[i]}
        if [[ $a =~ $PORT_FLAGS_RE ]]; then
            v=${CFG[i+1]:-}; i=$((i+2))
            info=$(flag_info "$a")
            if [[ ${info%% *} != "$proto" ]]; then out+=("$a" "$v"); continue; fi
            keep=()
            IFS=',' read -ra _p <<< "$v"
            for p in "${_p[@]}"; do
                [[ $p == "$port" ]] && removed=true || keep+=("$p")
            done
            (( ${#keep[@]} )) && out+=("$a" "$(IFS=','; echo "${keep[*]}")")
        elif [[ $a == --fail2ban ]]; then
            out+=("$a"); i=$((i+1))
        else
            out+=("$a" "${CFG[i+1]:-}"); i=$((i+2))
        fi
    done

    [[ $removed == true ]] || err "$proto/$port not found in $CONFIG_FILE (see: manage-fw port list)"
    (( ${#out[@]} )) || err "Refusing to leave an empty config"
    [[ $proto == tcp && ( $port == 80 || $port == 443 ) ]] \
        && warn "tcp $port is public by default: firewall.sh re-adds it on every run"

    cp "$CONFIG_FILE" "$CONFIG_FILE.bak"
    printf '%q ' "${out[@]}" > "$CONFIG_FILE"; echo >> "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"

    log "Removing $proto/$port, Docker will NOT be restarted"
    if ! apply_ports; then
        mv "$CONFIG_FILE.bak" "$CONFIG_FILE"
        err "Failed to apply: previous config restored"
    fi
    rm -f "$CONFIG_FILE.bak"

    echo ""
    echo -e "${GREEN}✓ $proto/$port closed${NC}"
}

cmd_port() {
    local sub=${1:-}
    shift || true
    case "$sub" in
        add)         cmd_port_add "$@" ;;
        remove|rm)   cmd_port_remove "$@" ;;
        list|ls|"")  cmd_port_list ;;
        *) err "Unknown port command: $sub (add|remove|list)" ;;
    esac
}

cmd_help() {
    echo -e "${BOLD}Usage:${NC} manage-fw <command> [args]"
    echo ""
    echo -e "${BOLD}IPs${NC} (whitelist for app ports)"
    echo "  add    <IP>   allow IP (nftables + Fail2Ban ignoreip, unbans it)"
    echo "  remove <IP>   block IP (nftables + Fail2Ban ignoreip, conntrack cleared)"
    echo "  list          whitelist + live nftables set + currently banned"
    echo ""
    echo -e "${BOLD}Ports${NC} (saved in config.args, survive firewall.sh --update, Docker NOT restarted)"
    echo "  port add <tcp|udp> <PORT|N-M> [--public|--private|--local]"
    echo "  port remove <tcp|udp> <PORT|N-M>"
    echo "  port list"
    echo ""
    echo -e "${BOLD}Other${NC}"
    echo "  reload        reapply nftables + Fail2Ban, restore Docker NAT"
    echo ""
    echo "Examples:"
    echo "  manage-fw add 203.0.113.50                  allow a single public IP"
    echo "  manage-fw add 10.0.0.0/24                   allow a CIDR block"
    echo "  manage-fw remove 203.0.113.50               revoke access"
    echo "  manage-fw list                              what is allowed/banned now"
    echo ""
    echo "  manage-fw port add tcp 5061                 whitelist IPs only (default)"
    echo "  manage-fw port add tcp 8443 --public        open to everyone"
    echo "  manage-fw port add tcp 5038 --private       RFC1918 networks only (LAN/Docker)"
    echo "  manage-fw port add tcp 9000 --local         127.0.0.1 only (tcp)"
    echo "  manage-fw port add udp 10000-20000          UDP range, whitelist IPs only"
    echo "  manage-fw port add udp 30000-31000 --public UDP range open to everyone"
    echo "  manage-fw port remove tcp 5061              close it everywhere"
    echo "  manage-fw port list                         show configured ports"
    echo ""
    if [[ "$FAIL2BAN" == true ]]; then
        echo "Fail2Ban jail: $JAIL_NAME (ignoreip synced live on add/remove, no reload)"
    fi
    echo "IPv4 only."
}

CMD="${1:-}"
IP="${2:-}"

case "$CMD" in
    add)
        [[ -n "$IP" ]] || err "Usage: manage-fw add <IP[/CIDR]>"
        cmd_add "$IP"
        ;;
    remove|rm)
        [[ -n "$IP" ]] || err "Usage: manage-fw remove <IP[/CIDR]>"
        cmd_remove "$IP"
        ;;
    list|ls)
        cmd_list
        ;;
    port|ports)
        shift
        cmd_port "$@"
        ;;
    reload)
        cmd_reload
        ;;
    help|--help|-h|"")
        cmd_help
        ;;
    *)
        echo -e "${RED}[x]${NC} Unknown command: $CMD" >&2
        echo ""
        cmd_help
        exit 1
        ;;
esac
MANAGE_FW_PORTS_EOF

chmod +x /usr/local/sbin/manage-fw
log "manage-fw installed at /usr/local/sbin/manage-fw"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo -e "  ${BOLD}✓ Firewall configured${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  nftables   : ${GREEN}active${NC}"
[[ "$ENABLE_FAIL2BAN" == true ]] && echo -e "  Fail2Ban   : ${GREEN}active (jail: ${JAIL_NAME})${NC}"
echo -e "  manage-fw  : ${GREEN}/usr/local/sbin/manage-fw${NC}"
echo -e "  Whitelist  : ${CYAN}/etc/fail2ban/ip.whitelist${NC}"
echo -e "  Log        : ${CYAN}${LOG_FILE}${NC}"
if [[ ${#TCP_PUBLIC_PORTS[@]} -gt 0 || ${#UDP_PUBLIC_PORTS[@]} -gt 0 || ${#TCP_PUBLIC_RANGES[@]} -gt 0 || ${#UDP_PUBLIC_RANGES[@]} -gt 0 ]]; then
    echo ""
    echo -e "  ${GREEN}Public ports (open to everyone):${NC}"
    [[ ${#TCP_PUBLIC_PORTS[@]} -gt 0 ]]   && echo -e "    TCP : ${TCP_PUBLIC_PORTS[*]}"
    [[ ${#UDP_PUBLIC_PORTS[@]} -gt 0 ]]   && echo -e "    UDP : ${UDP_PUBLIC_PORTS[*]}"
    [[ ${#TCP_PUBLIC_RANGES[@]} -gt 0 ]]  && echo -e "    TCP ranges : ${TCP_PUBLIC_RANGES[*]}"
    [[ ${#UDP_PUBLIC_RANGES[@]} -gt 0 ]]  && echo -e "    UDP ranges : ${UDP_PUBLIC_RANGES[*]}"
fi
if [[ ${#PRIVATE_TCP_PORTS[@]} -gt 0 || ${#PRIVATE_UDP_PORTS[@]} -gt 0 ]]; then
    echo ""
    echo -e "  ${GREEN}Private ports (RFC1918 networks only):${NC}"
    [[ ${#PRIVATE_TCP_PORTS[@]} -gt 0 ]]  && echo -e "    TCP : ${PRIVATE_TCP_PORTS[*]}"
    [[ ${#PRIVATE_UDP_PORTS[@]} -gt 0 ]]  && echo -e "    UDP : ${PRIVATE_UDP_PORTS[*]}"
fi
echo ""
echo -e "  ${YELLOW}WARNING:${NC} app ports blocked until IPs are added:"
echo -e "    ${YELLOW}manage-fw add <YOUR_IP>${NC}       → grants access"
echo -e "    ${YELLOW}manage-fw add 10.0.0.0/24${NC}    → allows CIDR block"
echo -e "    ${YELLOW}manage-fw remove <IP>${NC}         → blocks"
echo -e "    ${YELLOW}manage-fw list${NC}                → full status"
echo ""
echo -e "  SSH (port ${SSH_PORT}${EXTRA_SSH_PORT:+ and $EXTRA_SSH_PORT}) remains open to everyone."
echo ""
