# Changes

## 1.0.0
First version of Aspida: a firewall, ad blocker and WireGuard VPN in one, without root.
- **Firewall**: block any app on Wi-Fi and/or mobile data; block newly installed apps; let single apps skip the VPN.
- **Ad blocking**: ads and trackers are blocked by name (AdGuard DNS filter and StevenBlack hosts by default, more lists to choose), plus your own blocked and allowed domains.
- **HTTPS ad servers** are also blocked by the server name of the encrypted connection, so apps that look names up on their own are caught too. QUIC can be blocked so apps use HTTPS that can be checked.
- **WireGuard**: import a `.conf` file (or paste it) and send all traffic through the tunnel; the firewall and ad blocker keep working inside it. Kill switch: nothing leaves the phone outside the tunnel.
- **Log** of every connection and DNS lookup per app, with counters for data sent and received.
- Quick Settings tile, starts again after a restart, in-app updates.
