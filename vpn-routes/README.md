# VPN routes

A small macOS script for a split-tunnel VPN. It looks up a list of work sites and sends only those through the tunnel. [Read the case study](https://krishpatel-soc.vercel.app/work/vpn-routes).

1. Put your own sites in `DOMAINS`. Check that `INTERFACE` is your VPN's interface; it is `ppp0` here.
2. Connect the VPN.
3. Run the script. It asks for your password, because adding a route needs admin rights:
   ```bash
   ./vpn-routes.sh
   ```

The routes are gone after the VPN reconnects or the Mac restarts, so run it again then. It covers IPv4 addresses only.
