# Changes

## 1.1.0
- New **App Auditor** (Apps → Auditor): every installed app with its sensitive permissions (allowed or not), the known tracker libraries found in its code (over 80: ads, analytics, attribution, crash reporting, marketing, location data) and when it last used the camera, microphone or location. Sort by trackers or by recent use, block an app's internet from there.
- Last use of camera, microphone and location needs a one-time permission given from a computer with adb (the command is shown in the app, with a copy button).
- Apps list: each app shows its data and blocked connections without being cut off; shorter filter and search labels.

## 1.0.1
Bug fixes:
- Importing a WireGuard file crashed on Android 10–12.
- Switches and checkboxes (ad blocking, block lists, DNS server, …) sometimes didn't show the change until the screen was reopened.
- HTTPS ad servers were missed when the browser's first message was bigger than one packet (Chrome and other modern browsers); it is now collected over several packets.
- Dual apps and apps in the second space are now blocked together with the main app.
- The log could show a line twice and crash the list.
- Unusual names from the network can no longer crash the app; a broken packet can't stop the engine.
- Importing a configuration with the name of an existing one no longer replaces it.
- The notification and VPN permission questions now come one after the other; the log is read less often while the app is in the background (saves battery).

## 1.0.0
First version of Aspida: a firewall, ad blocker and WireGuard VPN in one, without root.
- **Firewall**: block any app on Wi-Fi and/or mobile data; block newly installed apps; let single apps skip the VPN.
- **Ad blocking**: ads and trackers are blocked by name (AdGuard DNS filter and StevenBlack hosts by default, more lists to choose), plus your own blocked and allowed domains.
- **HTTPS ad servers** are also blocked by the server name of the encrypted connection, so apps that look names up on their own are caught too. QUIC can be blocked so apps use HTTPS that can be checked.
- **WireGuard**: import a `.conf` file (or paste it) and send all traffic through the tunnel; the firewall and ad blocker keep working inside it. Kill switch: nothing leaves the phone outside the tunnel.
- **Log** of every connection and DNS lookup per app, with counters for data sent and received.
- Quick Settings tile, starts again after a restart, in-app updates.
