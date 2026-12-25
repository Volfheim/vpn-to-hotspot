#!/system/bin/sh

# Run under Magisk's actual standalone BusyBox ash. All networking commands
# are stateful doubles; no live rules or Android settings are changed.
set -eu
MODULE=$1
TESTDIR=$2
MOCK_RUN=/data/local/tmp/vpn2hs-regression-$$
export MOCK_RUN
mkdir -p "$MOCK_RUN"
trap 'rm -rf "$MOCK_RUN"' EXIT

ok() { printf 'OK %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; exit 1; }
contains() { grep -F -q -- "$2" "$1" || fail "$3"; }

sh -n "$MODULE/service.sh"
sh -n "$MODULE/uninstall.sh"
ok 'BusyBox ash syntax'
for family in 4 6; do
    printf '#!/system/bin/sh\n. "%s/mock_net.sh"\nmock_iptables_family %s "$@"\n' "$TESTDIR" "$family" > "$MOCK_RUN/iptables$family"
    chmod 755 "$MOCK_RUN/iptables$family"
done
printf '#!/system/bin/sh\n. "%s/mock_net.sh"\nmock_ip "$@"\n' "$TESTDIR" > "$MOCK_RUN/ip"
chmod 755 "$MOCK_RUN/ip"
for kind in hardware bpf; do
    printf '#!/system/bin/sh\n. "%s/mock_net.sh"\nmock_setting %s "$@"\n' "$TESTDIR" "$kind" > "$MOCK_RUN/$kind"
    chmod 755 "$MOCK_RUN/$kind"
done
for family in 4 6; do
    for table in filter nat; do
        for chain in FORWARD PREROUTING POSTROUTING; do : > "$MOCK_RUN/fw-$family-$table-$chain"; done
    done
done

VPN2HS_TEST=1 . "$MODULE/service.sh"
ip=$MOCK_RUN/ip
iptables=$MOCK_RUN/iptables4
ip6tables=$MOCK_RUN/iptables6
IP_FORWARD=$MOCK_RUN/forwarding
STATEFILE=$MOCK_RUN/state
LOGFILE=$MOCK_RUN/service.log
TABLES=$MOCK_RUN/tables
: > "$IP_FORWARD"
printf '%s\n' '255 local' '254 main' '1116 tun0' '1017 rmnet_data1' > "$TABLES"

# This failed in 1.4: the helper received (-t,nat,chain) but accepted only
# (table,chain), issuing "iptables -t -F nat".
configure_nat_chain 'tun0 1116' || fail 'NAT chain receives a valid table name'
contains "$MOCK_RUN/fw-4-nat-VPN2HS_NAT" '-o tun0 -j MASQUERADE' 'NAT MASQUERADE installed'
ok 'NAT argv regression'
configure_dns_chain 'tun0 1116' || fail 'DNS chain receives a valid table name'
contains "$MOCK_RUN/fw-4-nat-VPN2HS_DNS" '-p udp --dport 53' 'UDP DNS installed'
contains "$MOCK_RUN/fw-4-nat-VPN2HS_DNS" '-p tcp --dport 53' 'TCP DNS installed'
ok 'DNS argv regression'

state=$(read_vpn_tables)
[ "$state" = 'tun0 1116' ] || fail 'named VPN discovery excludes cellular'
printf '%s\n' '255 local' '254 main' > "$TABLES"
state=$(read_vpn_tables)
[ "$state" = 'tun0 2222' ] || fail 'numeric-only table discovery'
ok 'named and numeric-only VPN discovery'
touch "$MOCK_RUN/vpn-down"
[ -z "$(read_vpn_tables)" ] || fail 'removed interface remains selected'
rm "$MOCK_RUN/vpn-down"
ok 'VPN disappearance'

ip_rules_for_state 'tun0 1116
wg0 2222' > "$MOCK_RUN/rules"
contains "$MOCK_RUN/rules" 'iif wg0 goto 6000 pref 5040' 'multi-interface priority'
contains "$MOCK_RUN/rules" 'from 10.0.0.0/8 lookup 1116 pref 5050' 'source routing priority'
ok 'multiple interfaces have distinct rule priorities'

# Caller variables must survive nested helpers; the old version reused
# global state/table/iface names throughout the service.
state=caller-state
table=caller-table
iface=caller-iface
new_state=caller-new-state
apply_state '' 'tun0 1116' || fail 'active VPN apply'
[ "$state/$table/$iface/$new_state" = 'caller-state/caller-table/caller-iface/caller-new-state' ] || fail 'nested function clobbered caller variables'
rules_present 'tun0 1116' || fail 'policy health after successful apply'
firewall_present 'tun0 1116' || fail 'firewall health after successful apply'
[ ! -e "$MOCK_RUN/fw-4-filter-VPN2HS_GUARD" ] || fail 'guard retained after successful apply'
ok 'active VPN NAT/DNS/policy and variable isolation'

rm "$MOCK_RUN/rule-5030"
if rules_present 'tun0 1116'; then fail 'missing source policy ignored'; fi
apply_state 'tun0 1116' 'tun0 1116' || fail 'same-interface rule repair'
ok 'partial policy deletion is detected and repaired'
rm "$MOCK_RUN/fw-4-nat-VPN2HS_DNS"
if firewall_present 'tun0 1116'; then fail 'missing DNS chain ignored'; fi
apply_state 'tun0 1116' 'tun0 1116' || fail 'same-interface DNS repair'
ok 'partial firewall deletion is detected and repaired'

apply_state 'tun0 1116' '' || fail 'VPN-off apply'
contains "$MOCK_RUN/fw-4-filter-VPN2HS_FWD" '-s 10.0.0.0/8 -j REJECT' 'VPN-off fail-closed filter'
[ ! -s "$MOCK_RUN/fw-4-nat-VPN2HS_NAT" ] || fail 'stale NAT remains with VPN off'
apply_state '' 'tun0 2222' || fail 'VPN-on apply with new table'
contains "$MOCK_RUN/rule-5030" 'lookup 2222' 'reconnected VPN uses new table'
ok 'VPN off/on lifecycle with new routing table'

printf '%s\n' '4 nat -F VPN2HS_NAT' > "$MOCK_RUN/fail"
if apply_state 'tun0 2222' 'tun0 2222'; then fail 'NAT error reported as success'; fi
contains "$MOCK_RUN/fw-4-filter-FORWARD" '-j VPN2HS_GUARD' 'failed apply retains guard'
[ "$(sed -n '1p' "$MOCK_RUN/fw-4-filter-FORWARD")" = '-j VPN2HS_GUARD' ] || fail 'guard is not first in FORWARD'
rm "$MOCK_RUN/fail"
apply_state 'tun0 2222' 'tun0 2222' || fail 'recovery after NAT error'
ok 'NAT failure stays blocked and recovers'

touch "$MOCK_RUN/fail-ip"
if apply_state 'tun0 2222' 'tun0 2222'; then fail 'policy error reported as success'; fi
contains "$MOCK_RUN/fw-4-filter-FORWARD" '-j VPN2HS_GUARD' 'policy failure retains guard'
rm "$MOCK_RUN/fail-ip"
apply_state 'tun0 2222' 'tun0 2222' || fail 'policy failure recovery'
ok 'policy failure stays blocked and recovers'

contains "$MOCK_RUN/fw-6-filter-VPN2HS6_FWD" 'icmp6-no-route' 'IPv6 block missing'
ok 'owned IPv6 block'
settings=$MOCK_RUN/hardware
device_config=$MOCK_RUN/bpf
OFFLOAD_STATE=$MOCK_RUN/saved-hardware
BPF_STATE=$MOCK_RUN/saved-bpf
save_disable_offload || fail 'offload configuration'
[ "$(cat "$MOCK_RUN/setting-hardware")" = 1 ] || fail 'hardware offload still enabled'
[ "$(cat "$MOCK_RUN/setting-bpf")" = false ] || fail 'BPF offload still enabled'
save_disable_offload || fail 'idempotent offload configuration'
[ "$(cat "$OFFLOAD_STATE")" = null ] || fail 'original hardware value overwritten'
restore_offload
[ ! -e "$MOCK_RUN/setting-hardware" ] || fail 'hardware setting not restored'
[ ! -e "$MOCK_RUN/setting-bpf" ] || fail 'BPF setting not restored'
ok 'hardware and BPF settings are verified and restored'
touch "$MOCK_RUN/fail-setting"
if save_disable_offload; then fail 'offload write error reported as success'; fi
rm "$MOCK_RUN/fail-setting"
save_disable_offload || fail 'offload retry'
touch "$MOCK_RUN/fail-setting"
restore_offload
[ -f "$OFFLOAD_STATE" ] && [ -f "$BPF_STATE" ] || fail 'failed restore discarded saved values'
rm "$MOCK_RUN/fail-setting"
restore_offload
ok 'offload write failures are detected and recoverable'
printf '%s\n' '4 filter -N unrelated' >> "$MOCK_RUN/commands"
"$iptables" -N unrelated
"$iptables" -A unrelated -j RETURN
active_state='tun0 2222'
cleanup_all
contains "$MOCK_RUN/fw-4-filter-unrelated" '-j RETURN' 'cleanup removed unrelated chain'
[ ! -e "$MOCK_RUN/fw-4-filter-VPN2HS_FWD" ] || fail 'owned filter remains after cleanup'
[ ! -e "$MOCK_RUN/fw-6-filter-VPN2HS6_FWD" ] || fail 'owned IPv6 filter remains after cleanup'
ok 'owned cleanup preserves unrelated firewall'
ok 'all regressions passed'
