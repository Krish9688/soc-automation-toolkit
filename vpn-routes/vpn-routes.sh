#!/bin/bash
#
# vpn-routes.sh
# Adds routes through the VPN tunnel (ppp0) for specific work domains,
# since this VPN is split-tunnel and doesn't route these by default.
#
# USAGE:
#   1. Connect to the VPN first (via OpenVPN app).
#   2. Run this script: ./vpn-routes.sh
#   3. Re-run it any time after reconnecting the VPN, since these
#      routes do NOT persist across reconnects/reboots.
#

INTERFACE="ppp0"

# Add/remove hostnames here as needed. Include specific subdomains you
# actually use, since a route to the root domain's IP does not
# automatically cover subdomains on a different IP.
#
# NOTE: Ports (e.g. siem.example.com:8082) do NOT need separate entries.
# Routing happens at the IP level, so once a hostname is routed, every
# port on that host goes through the tunnel automatically.
DOMAINS=(
  "example.com"
  "www.example.com"
  "siem.example.com"
  "support.example.com"
)

# Ask for sudo password once up front, cached for the rest of the script
sudo -v

for domain in "${DOMAINS[@]}"; do
  echo "Resolving $domain ..."
  ips=$(dig +short "$domain" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')

  if [ -z "$ips" ]; then
    echo "  No A record found for $domain — skipping."
    continue
  fi

  for ip in $ips; do
    echo "  Routing $ip ($domain) via $INTERFACE"
    sudo route -n add -host "$ip" -interface "$INTERFACE" > /dev/null 2>&1
  done
done

echo ""
echo "Done. Current routes via $INTERFACE:"
netstat -nr | grep "$INTERFACE"
