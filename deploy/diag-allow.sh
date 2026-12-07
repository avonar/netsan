#!/bin/sh
# Forced command for the "diag" user on a target host. Install as
# /usr/local/bin/diag-allow (EdgeOS: /config/scripts/diag-allow, survives upgrades)
# and reference it from authorized_keys:
#
#   command="/usr/local/bin/diag-allow",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc ssh-ed25519 AAAA... netsan
#
# Only exact command strings from the netsan catalog run. Keep the lists in sync.
case "$SSH_ORIGINAL_COMMAND" in
"ip -j addr" | "ip -j route" | "ip -j -6 route" | "ip -j rule" | "ss -tuna" | \
"sudo -n wg show all" | "sudo -n nft list ruleset" | \
"/opt/vyatta/bin/vyatta-op-cmd-wrapper show interfaces" | \
"/opt/vyatta/bin/vyatta-op-cmd-wrapper show ip route" | \
"/opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration commands")
	# The string matched a fixed entry, so word splitting is safe here.
	exec $SSH_ORIGINAL_COMMAND
	;;
*)
	echo "diag-allow: command not allowed" >&2
	exit 126
	;;
esac
