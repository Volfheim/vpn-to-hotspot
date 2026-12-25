#!/system/bin/sh

# VPN To Hotspot runtime for Magisk late_start service.
# The module owns only its named firewall chains and policy priorities.

MODDIR=${0%/*}
CONFIG=/data/adb/vpn-to-hotspot.conf
TABLES=/data/misc/net/rt_tables
LOGFILE=/data/adb/vpn-to-hotspot.log
STATEFILE=/data/adb/vpn-to-hotspot.state
OFFLOAD_STATE=/data/adb/vpn-to-hotspot.offload
BPF_STATE=/data/adb/vpn-to-hotspot.bpf-offload
IP_FORWARD=/proc/sys/net/ipv4/ip_forward

ip=/system/bin/ip
iptables=/system/bin/iptables
ip6tables=/system/bin/ip6tables
settings=/system/bin/settings
device_config=/system/bin/device_config

PRIVATE_CIDRS="10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16"
DNS_IPV4=1.1.1.1
FAIL_CLOSED=1
IPV6_BLOCK=1
DISABLE_TETHER_OFFLOAD=1
POLL_SECONDS=2
VPN_IFACES=

# Optional overrides are deliberately kept in /data/adb, outside the module.
# Example: VPN_IFACES="tun0 wg0" or DNS_IPV4=10.10.14.2
[ "${VPN2HS_TEST:-0}" != 1 ] && [ -f "$CONFIG" ] && . "$CONFIG"

FWD_CHAIN=VPN2HS_FWD
NAT_CHAIN=VPN2HS_NAT
DNS_CHAIN=VPN2HS_DNS
FWD6_CHAIN=VPN2HS6_FWD
GUARD_CHAIN=VPN2HS_GUARD
BPF_KEY=override_tether_enable_bpf_offload

log_msg() {
    local msg=$*
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOGFILE" 2>/dev/null
    /system/bin/log -t vpn-to-hotspot "$msg" 2>/dev/null
}

android_command() {
    local output rc=0
    # Binder shell commands must not receive stdout/stderr file descriptors
    # for Magisk's private /data/adb log, which system_server cannot access.
    output=$("$@" 2>&1) || rc=$?
    if [ "$rc" != 0 ]; then
        log_msg "Android command failed ($rc): $*; $output"
    fi
    return "$rc"
}

is_vpn_iface() {
    case "$1" in
        tun*|tap*|ppp*|wg*|awg*|vpn*|ipsec*|utun*|tailscale*|zt*) return 0 ;;
    esac
    return 1
}

is_link_up() {
    "$ip" link show "$1" >/dev/null 2>&1
}

table_for_iface() {
    local iface=$1 index name rest

    if [ -f "$TABLES" ]; then
        while read -r index name rest; do
            [ "$name" = "$iface" ] && {
                printf '%s\n' "$index"
                return 0
            }
        done < "$TABLES"
    fi

    # WireGuard and third-party VPNs may use a numeric-only table. The
    # `table N` suffix is present in `ip route show table all` on Android.
    "$ip" -4 route show table all 2>/dev/null \
        | /system/bin/grep -E " dev ${iface}( |$)" \
        | /system/bin/sed -n 's/.*[[:space:]]table[[:space:]]\([0-9][0-9]*\).*/\1/p' \
        | /system/bin/head -n 1
}

append_state() {
    local iface=$1 table=$2
    [ -z "$iface" ] || [ -z "$table" ] && return

    if [ -n "$VPN_STATE" ]; then
        printf '%s\n' "$VPN_STATE" | /system/bin/grep -F -x -q "$iface $table" && return
    fi

    if [ -z "$VPN_STATE" ]; then
        VPN_STATE="$iface $table"
    else
        VPN_STATE="$VPN_STATE
$iface $table"
    fi
}

read_vpn_tables() {
    local VPN_STATE= iface table index name rest path

    if [ -n "$VPN_IFACES" ]; then
        for iface in $VPN_IFACES; do
            is_vpn_iface "$iface" || continue
            is_link_up "$iface" || continue
            table=$(table_for_iface "$iface")
            append_state "$iface" "$table"
        done
        printf '%s\n' "$VPN_STATE"
        return
    fi

    # Android's netd normally publishes a named table here, which is the
    # authoritative path for VpnService interfaces such as tun0.
    if [ -f "$TABLES" ]; then
        while read -r index name rest; do
            [ -n "$index" ] || continue
            [ -n "$name" ] || continue
            is_vpn_iface "$name" || continue
            is_link_up "$name" || continue
            append_state "$name" "$index"
        done < "$TABLES"
    fi

    # Fallback for numeric-only policy tables. Scan only VPN-shaped links so
    # ordinary cellular/Wi-Fi tables can never become an upstream candidate.
    if [ -z "$VPN_STATE" ] && [ -d /sys/class/net ]; then
        for path in /sys/class/net/*; do
            iface=${path##*/}
            is_vpn_iface "$iface" || continue
            is_link_up "$iface" || continue
            table=$(table_for_iface "$iface")
            append_state "$iface" "$table"
        done
    fi

    printf '%s\n' "$VPN_STATE"
}

first_table_index() {
    local state=$1
    printf '%s\n' "$state" | while read -r iface table; do
        [ -n "$table" ] && {
            printf '%s\n' "$table"
            return 0
        }
    done
}

ip_rules_for_state() {
    local state=$1 primary_table pref iface table cidr
    primary_table=$(first_table_index "$state")
    [ -n "$primary_table" ] || return 0

    printf '%s\n' 'iif lo goto 6000 pref 5000'

    pref=5010
    while read -r iface table; do
        [ -n "$iface" ] || continue
        printf 'iif %s lookup main suppress_prefixlength 0 pref %s\n' "$iface" "$pref"
        pref=$((pref + 10))
        printf 'iif %s goto 6000 pref %s\n' "$iface" "$pref"
        pref=$((pref + 10))
    done <<EOF
$state
EOF

    for cidr in $PRIVATE_CIDRS; do
        printf 'from %s lookup %s pref %s\n' "$cidr" "$primary_table" "$pref"
        pref=$((pref + 10))
    done

    printf '%s\n' 'nop pref 6000'
}

cleanup_ip_rules() {
    local state=$1 rule
    [ -n "$state" ] || return 0

    while read -r rule; do
        [ -n "$rule" ] || continue
        while "$ip" rule del $rule >/dev/null 2>&1; do :; done
    done <<EOF
$(ip_rules_for_state "$state")
EOF
}

rules_present() {
    local state=$1 rule pref output iface cidr primary_table primary_iface
    [ -n "$state" ] || return 0
    primary_table=$(first_table_index "$state")
    primary_iface=${state%% *}
    while read -r rule; do
        [ -n "$rule" ] || continue
        pref=${rule##* pref }
        output=$("$ip" -4 rule show pref "$pref" 2>/dev/null)
        case "$rule" in
            'iif lo goto '*) echo "$output" | grep -F -q 'iif lo goto 6000' || return 1 ;;
            iif*)
                iface=${rule#iif }
                iface=${iface%% *}
                case "$rule" in
                    *'lookup main'*) echo "$output" | grep -F -q "iif $iface lookup main suppress_prefixlength 0" || return 1 ;;
                    *) echo "$output" | grep -F -q "iif $iface goto 6000" || return 1 ;;
                esac
                ;;
            from*)
                cidr=${rule#from }
                cidr=${cidr%% *}
                case "$output" in
                    *"from $cidr lookup $primary_table "*|*"from $cidr lookup $primary_iface "*) ;;
                    *) return 1 ;;
                esac
                ;;
            nop*) echo "$output" | grep -q ' nop' || return 1 ;;
        esac
    done <<EOF
$(ip_rules_for_state "$state")
EOF
    return 0
}

delete_jump() {
    local table=$1 chain=$2
    while "$iptables" -w 5 -t "$table" -D FORWARD -j "$chain" >/dev/null 2>&1; do :; done
}

delete_ipv6_jump() {
    local chain=$1
    while "$ip6tables" -w 5 -D FORWARD -j "$chain" >/dev/null 2>&1; do :; done
}

delete_nat_jump() {
    local chain=$1
    while "$iptables" -w 5 -t nat -D POSTROUTING -j "$chain" >/dev/null 2>&1; do :; done
    while "$iptables" -w 5 -t nat -D PREROUTING -j "$chain" >/dev/null 2>&1; do :; done
}

cleanup_firewall() {
    delete_jump filter "$FWD_CHAIN"
    delete_nat_jump "$NAT_CHAIN"
    delete_nat_jump "$DNS_CHAIN"
    "$iptables" -w 5 -F "$FWD_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -X "$FWD_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -t nat -F "$NAT_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -t nat -X "$NAT_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -t nat -F "$DNS_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -t nat -X "$DNS_CHAIN" >/dev/null 2>&1 || true
}

ensure_chain() {
    local table=$1 chain=$2
    "$iptables" -w 5 -t "$table" -N "$chain" >/dev/null 2>&1 || true
    "$iptables" -w 5 -t "$table" -F "$chain"
}

ensure_jump() {
    local table=$1 chain=$2 position=1
    [ "$FAIL_CLOSED" = 1 ] && position=2
    if ! "$iptables" -w 5 -t "$table" -C FORWARD -j "$chain" >/dev/null 2>&1; then
        "$iptables" -w 5 -t "$table" -I FORWARD "$position" -j "$chain"
    fi
}

ensure_nat_jump() {
    local base=$1 chain=$2
    if ! "$iptables" -w 5 -t nat -C "$base" -j "$chain" >/dev/null 2>&1; then
        "$iptables" -w 5 -t nat -I "$base" 1 -j "$chain"
    fi
}

remove_emergency_block() {
    delete_jump filter "$GUARD_CHAIN"
    "$iptables" -w 5 -F "$GUARD_CHAIN" >/dev/null 2>&1 || true
    "$iptables" -w 5 -X "$GUARD_CHAIN" >/dev/null 2>&1 || true
    return 0
}

install_emergency_block() {
    local cidr
    [ "$FAIL_CLOSED" = 1 ] || return 0
    "$iptables" -w 5 -N "$GUARD_CHAIN" >/dev/null 2>&1 || true
    for cidr in $PRIVATE_CIDRS; do
        if ! "$iptables" -w 5 -C "$GUARD_CHAIN" -s "$cidr" -j REJECT --reject-with icmp-net-unreachable >/dev/null 2>&1; then
            "$iptables" -w 5 -A "$GUARD_CHAIN" -s "$cidr" -j REJECT --reject-with icmp-net-unreachable || return 1
        fi
    done
    if ! "$iptables" -w 5 -C FORWARD -j "$GUARD_CHAIN" >/dev/null 2>&1; then
        "$iptables" -w 5 -I FORWARD 1 -j "$GUARD_CHAIN" || return 1
    fi
    return 0
}

configure_filter_chain() {
    local state=$1 iface table cidr
    ensure_chain filter "$FWD_CHAIN" || return 1
    ensure_jump filter "$FWD_CHAIN" || return 1

    while read -r iface table; do
        [ -n "$iface" ] || continue
        for cidr in $PRIVATE_CIDRS; do
            "$iptables" -w 5 -A "$FWD_CHAIN" -s "$cidr" -o "$iface" -j ACCEPT || return 1
        done
        "$iptables" -w 5 -A "$FWD_CHAIN" -i "$iface" -j ACCEPT || return 1
    done <<EOF
$state
EOF

    # A VPN disappearing must stop forwarded private-source traffic instead
    # of letting Android's tethering chain choose cellular as a fallback.
    if [ "$FAIL_CLOSED" = 1 ]; then
        for cidr in $PRIVATE_CIDRS; do
            "$iptables" -w 5 -A "$FWD_CHAIN" -s "$cidr" -j REJECT --reject-with icmp-net-unreachable || return 1
        done
    fi
    return 0
}

configure_nat_chain() {
    local state=$1 iface table cidr
    ensure_chain nat "$NAT_CHAIN" || return 1
    ensure_nat_jump POSTROUTING "$NAT_CHAIN" || return 1

    while read -r iface table; do
        [ -n "$iface" ] || continue
        for cidr in $PRIVATE_CIDRS; do
            "$iptables" -w 5 -t nat -A "$NAT_CHAIN" -s "$cidr" -o "$iface" -j MASQUERADE || return 1
        done
    done <<EOF
$state
EOF
    return 0
}

configure_dns_chain() {
    local state=$1 iface table cidr
    ensure_chain nat "$DNS_CHAIN" || return 1
    ensure_nat_jump PREROUTING "$DNS_CHAIN" || return 1

    while read -r iface table; do
        [ -n "$iface" ] || continue
        for cidr in $PRIVATE_CIDRS; do
            "$iptables" -w 5 -t nat -A "$DNS_CHAIN" -s "$cidr" ! -i "$iface" -p udp --dport 53 -j DNAT --to-destination "$DNS_IPV4" || return 1
            "$iptables" -w 5 -t nat -A "$DNS_CHAIN" -s "$cidr" ! -i "$iface" -p tcp --dport 53 -j DNAT --to-destination "$DNS_IPV4" || return 1
        done
    done <<EOF
$state
EOF
    return 0
}

configure_ipv6_block() {
    [ "$IPV6_BLOCK" = 1 ] || return 0
    if [ ! -x "$ip6tables" ]; then
        log_msg "ip6tables is missing; refusing to leave IPv6 forwarding unblocked"
        return 1
    fi

    "$ip6tables" -w 5 -N "$FWD6_CHAIN" >/dev/null 2>&1 || true
    if ! "$ip6tables" -w 5 -C "$FWD6_CHAIN" -j REJECT --reject-with icmp6-no-route >/dev/null 2>&1; then
        "$ip6tables" -w 5 -A "$FWD6_CHAIN" -j REJECT --reject-with icmp6-no-route || return 1
    fi
    if ! "$ip6tables" -w 5 -C FORWARD -j "$FWD6_CHAIN" >/dev/null 2>&1; then
        "$ip6tables" -w 5 -I FORWARD 1 -j "$FWD6_CHAIN" || return 1
    fi
    return 0
}

configure_firewall() {
    local state=$1
    install_emergency_block || return 1
    configure_ipv6_block || return 1
    cleanup_firewall
    configure_filter_chain "$state" || return 1
    configure_nat_chain "$state" || return 1
    configure_dns_chain "$state" || return 1
    return 0
}

enable_forwarding() {
    [ -e "$IP_FORWARD" ] && printf '1\n' > "$IP_FORWARD" 2>/dev/null || true
}

save_disable_offload() {
    local old current
    [ "$DISABLE_TETHER_OFFLOAD" = 1 ] || return 0
    [ -x "$settings" ] || return 1

    if [ ! -f "$OFFLOAD_STATE" ]; then
        old=$("$settings" get global tether_offload_disabled 2>/dev/null) || return 1
        case "$old" in null|0|1) ;; *) return 1 ;; esac
        printf '%s\n' "$old" > "$OFFLOAD_STATE" || return 1
    fi
    current=$("$settings" get global tether_offload_disabled 2>/dev/null) || return 1
    if [ "$current" != 1 ]; then
        android_command "$settings" put global tether_offload_disabled 1 || return 1
        [ "$("$settings" get global tether_offload_disabled 2>/dev/null)" = 1 ] || return 1
        log_msg "hardware tether offload disabled (verified)"
    fi

    # AOSP BPF offload is independent of the hardware-offload setting.
    if [ -x "$device_config" ]; then
        if [ ! -f "$BPF_STATE" ]; then
            old=$("$device_config" get connectivity "$BPF_KEY" 2>/dev/null) || return 1
            case "$old" in null|true|false) ;; *) return 1 ;; esac
            printf '%s\n' "$old" > "$BPF_STATE" || return 1
        fi
        current=$("$device_config" get connectivity "$BPF_KEY" 2>/dev/null) || return 1
        if [ "$current" != false ]; then
            android_command "$device_config" put connectivity "$BPF_KEY" false || return 1
            [ "$("$device_config" get connectivity "$BPF_KEY" 2>/dev/null)" = false ] || return 1
            log_msg "BPF tether offload override disabled (verified); reboot needed if tethering was already initialized"
        fi
    fi
    return 0
}

restore_offload() {
    local old
    if [ -f "$OFFLOAD_STATE" ]; then
        old=$(sed -n '1p' "$OFFLOAD_STATE")
        case "$old" in
            null) android_command "$settings" delete global tether_offload_disabled && rm -f "$OFFLOAD_STATE" ;;
            0|1) android_command "$settings" put global tether_offload_disabled "$old" && rm -f "$OFFLOAD_STATE" ;;
        esac
    fi
    if [ -f "$BPF_STATE" ] && [ -x "$device_config" ]; then
        old=$(sed -n '1p' "$BPF_STATE")
        case "$old" in
            null) android_command "$device_config" delete connectivity "$BPF_KEY" && rm -f "$BPF_STATE" ;;
            true|false) android_command "$device_config" put connectivity "$BPF_KEY" "$old" && rm -f "$BPF_STATE" ;;
        esac
    fi
    return 0
}

write_state() {
    printf '%s\n' "$1" > "$STATEFILE" 2>/dev/null
}

apply_state() {
    local old_state=$1 new_state=$2 setup_ok rule

    if ! configure_firewall "$new_state"; then
        log_msg "firewall configuration failed; owned fail-closed guard retained"
        return 1
    fi
    cleanup_ip_rules "$old_state"
    cleanup_ip_rules "$new_state"
    if [ -n "$new_state" ]; then
        setup_ok=0
        while read -r rule; do
            [ -n "$rule" ] || continue
            if ! "$ip" rule add $rule >/dev/null 2>&1; then
                setup_ok=1
            fi
        done <<EOF
$(ip_rules_for_state "$new_state")
EOF
        if [ "$setup_ok" != 0 ]; then
            log_msg "failed to install policy rules; owned fail-closed guard retained"
            return 1
        fi
    fi
    enable_forwarding
    "$ip" route flush cache >/dev/null 2>&1
    write_state "$new_state"
    remove_emergency_block
    log_msg "routing configured; VPN tables: ${new_state:-none}"
    return 0
}

firewall_present() {
    local state=$1 first iface table cidr
    first=$("$iptables" -w 5 -S FORWARD 2>/dev/null | sed -n '2p')
    [ "$first" = "-A FORWARD -j $FWD_CHAIN" ] || return 1
    "$iptables" -w 5 -t nat -C POSTROUTING -j "$NAT_CHAIN" >/dev/null 2>&1 || return 1
    "$iptables" -w 5 -t nat -C PREROUTING -j "$DNS_CHAIN" >/dev/null 2>&1 || return 1
    for cidr in $PRIVATE_CIDRS; do
        if [ "$FAIL_CLOSED" = 1 ]; then
            "$iptables" -w 5 -C "$FWD_CHAIN" -s "$cidr" -j REJECT --reject-with icmp-net-unreachable >/dev/null 2>&1 || return 1
        fi
    done
    while read -r iface table; do
        [ -n "$iface" ] || continue
        "$iptables" -w 5 -C "$FWD_CHAIN" -i "$iface" -j ACCEPT >/dev/null 2>&1 || return 1
        for cidr in $PRIVATE_CIDRS; do
            "$iptables" -w 5 -C "$FWD_CHAIN" -s "$cidr" -o "$iface" -j ACCEPT >/dev/null 2>&1 || return 1
            "$iptables" -w 5 -t nat -C "$NAT_CHAIN" -s "$cidr" -o "$iface" -j MASQUERADE >/dev/null 2>&1 || return 1
            "$iptables" -w 5 -t nat -C "$DNS_CHAIN" -s "$cidr" ! -i "$iface" -p udp --dport 53 -j DNAT --to-destination "$DNS_IPV4" >/dev/null 2>&1 || return 1
            "$iptables" -w 5 -t nat -C "$DNS_CHAIN" -s "$cidr" ! -i "$iface" -p tcp --dport 53 -j DNAT --to-destination "$DNS_IPV4" >/dev/null 2>&1 || return 1
        done
    done <<EOF
$state
EOF
    if [ -n "$state" ] && [ -e "$IP_FORWARD" ]; then
        [ "$(cat "$IP_FORWARD")" = 1 ] || return 1
    fi
    if [ "$IPV6_BLOCK" = 1 ]; then
        "$ip6tables" -w 5 -C FORWARD -j "$FWD6_CHAIN" >/dev/null 2>&1 || return 1
        "$ip6tables" -w 5 -C "$FWD6_CHAIN" -j REJECT --reject-with icmp6-no-route >/dev/null 2>&1 || return 1
    fi
    return 0
}

cleanup_all() {
    cleanup_ip_rules "$active_state"
    cleanup_firewall
    remove_emergency_block
    if [ -x "$ip6tables" ]; then
        delete_ipv6_jump "$FWD6_CHAIN"
        "$ip6tables" -w 5 -F "$FWD6_CHAIN" >/dev/null 2>&1 || true
        "$ip6tables" -w 5 -X "$FWD6_CHAIN" >/dev/null 2>&1 || true
    fi
    write_state ''
    # Keep the override across service restarts/reboots: BpfCoordinator reads
    # it once in its constructor, before late_start can change it again.
    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
        restore_offload
    fi
}

if [ "${VPN2HS_TEST:-0}" = 1 ]; then
    # Allows the on-device regression harness to load functions without
    # entering the long-running Magisk service loop.
    return 0 2>/dev/null || exit 0
fi

if [ ! -x "$ip" ] || [ ! -x "$iptables" ]; then
    log_msg "required ip/iptables binary is missing"
    exit 1
fi

active_state=
exec >> "$LOGFILE" 2>&1
# Avoid a second service instance racing the Magisk boot instance.
exec 9>/data/adb/vpn-to-hotspot.lock
flock -n 9 || exit 0
trap cleanup_all EXIT
trap 'exit 0' INT TERM
install_emergency_block || log_msg "cannot install initial fail-closed guard"

waited=0
while [ ! -f "$TABLES" ] && [ "$waited" -lt 60 ]; do
    sleep 1
    waited=$((waited + 1))
done

# SettingsProvider and DeviceConfig may not be ready in late_start.
waited=0
while [ "$(/system/bin/getprop sys.boot_completed)" != 1 ] && [ "$waited" -lt 180 ]; do
    sleep 1
    waited=$((waited + 1))
done
save_disable_offload || log_msg "offload configuration not verified; will retry"

previous_state=
[ -f "$STATEFILE" ] && previous_state=$(cat "$STATEFILE" 2>/dev/null)
[ -n "$previous_state" ] && cleanup_ip_rules "$previous_state"
active_state=$previous_state

new_state=$(read_vpn_tables)
log_msg "started; VPN tables: ${new_state:-none}"
if apply_state "$previous_state" "$new_state"; then
    active_state=$new_state
fi
offload_ticks=0

while :; do
    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
        log_msg "module disabled/removed; stopping and restoring settings"
        exit 0
    fi
    new_state=$(read_vpn_tables)
    if [ "$active_state" != "$new_state" ]; then
        log_msg "network state changed; VPN tables: ${new_state:-none}"
        if apply_state "$active_state" "$new_state"; then
            active_state=$new_state
        fi
    elif ! rules_present "$active_state" || ! firewall_present "$active_state"; then
        # Re-apply if netd or a VPN app rewrote policy/firewall state while
        # keeping the same interface and table names.
        log_msg "owned routing state missing; reapplying"
        apply_state "$active_state" "$new_state"
    fi
    offload_ticks=$((offload_ticks + 1))
    if [ "$offload_ticks" -ge 15 ]; then
        save_disable_offload || log_msg "offload configuration not verified"
        enable_forwarding
        offload_ticks=0
    fi
    sleep "$POLL_SECONDS"
done
