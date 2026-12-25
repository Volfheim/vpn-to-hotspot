#!/system/bin/sh

# Magisk uninstalls on reboot, when kernel rules have already disappeared.
# Use the same verified restoration logic as the runtime.

MODDIR=${0%/*}
VPN2HS_TEST=1 . "$MODDIR/service.sh"
restore_offload
