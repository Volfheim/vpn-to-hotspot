#!/system/bin/sh

# Validate real Android xtables targets with unreferenced temporary chains.
# No jumps are added to live filter/NAT hooks.
set -eu
MODULE=$1
VPN2HS_TEST=1 . "$MODULE/service.sh"
FWD_CHAIN=V2HTEST_F_$$
NAT_CHAIN=V2HTEST_N_$$
DNS_CHAIN=V2HTEST_D_$$
FWD6_CHAIN=V2HTEST_6_$$
cleanup_smoke() {
    "$iptables" -w 5 -F "$FWD_CHAIN" 2>/dev/null || true
    "$iptables" -w 5 -X "$FWD_CHAIN" 2>/dev/null || true
    for chain in "$NAT_CHAIN" "$DNS_CHAIN"; do
        "$iptables" -w 5 -t nat -F "$chain" 2>/dev/null || true
        "$iptables" -w 5 -t nat -X "$chain" 2>/dev/null || true
    done
    "$ip6tables" -w 5 -F "$FWD6_CHAIN" 2>/dev/null || true
    "$ip6tables" -w 5 -X "$FWD6_CHAIN" 2>/dev/null || true
}
trap cleanup_smoke EXIT
ensure_jump() { :; }
ensure_nat_jump() { :; }
configure_filter_chain 'tun0 1047'
configure_nat_chain 'tun0 1047'
configure_dns_chain 'tun0 1047'
"$ip6tables" -w 5 -N "$FWD6_CHAIN"
"$ip6tables" -w 5 -A "$FWD6_CHAIN" -j REJECT --reject-with icmp6-no-route
"$iptables" -w 5 -S "$FWD_CHAIN"
"$iptables" -w 5 -t nat -S "$NAT_CHAIN"
"$iptables" -w 5 -t nat -S "$DNS_CHAIN"
"$ip6tables" -w 5 -S "$FWD6_CHAIN"
printf 'OK native filter/MASQUERADE/DNAT/IPv6 targets, without live hooks\n'
