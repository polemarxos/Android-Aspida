<p align="center"><img src="docs/icon.png" width="128" alt="Aspida icon"></p>

# Aspida

**Firewall, ad blocker and WireGuard VPN for Android, in one app, without root.**

*Aspida* (ασπίδα) is the round shield of the ancient Greek hoplites.

Android lets only one VPN app run at a time, so a firewall (like NetGuard), an ad blocker (like AdGuard)
and WireGuard normally can't be used together. Aspida does all three in a single VPN on the phone:

| | |
|---|---|
| **Firewall** | Block any app on Wi-Fi and/or mobile data. New apps can start blocked. The shield icon lets an app skip Aspida completely and connect directly (no VPN, WireGuard, firewall or ad blocking); Android Auto does so from the start. |
| **Ad blocker** | The same lists and groups as uBlock Origin: Built-in (uBlock filters), Ads (EasyList, AdGuard Mobile Ads), Privacy (EasyPrivacy), Multipurpose (Peter Lowe's list), Cookie notices, Annoyances and Regions (Greek AdBlock Filter), plus your own domains. An extra group, **Apps and phone** (AdGuard DNS filter), blocks ad, tracker and phone-maker data servers in apps and browsers; its exceptions never undo the other lists' blocks. In browsers Aspida filters, a site's own name that really points to a tracker company (CNAME) is caught too, as uBlock Origin does in Firefox: only the files a page loads from it are blocked, never the page itself. |
| **Local Network Protection** | On by default: local devices go through the tunnel and can't be reached, except on Wi-Fi you trust (TV, printer, NAS work there). Off: local devices can be reached on every network. The internet always stays in WireGuard; only the fixed private ranges are opened, never what the network claims is local, and the VPN's own DNS stays in the tunnel. |
| **Ad servers by name** | Encrypted connections announce the server's name, and plain web (HTTP) requests carry it too. Aspida reads it (without decrypting anything) and stops connections to listed servers, even when an app looks names up on its own. The same works for QUIC (HTTP/3): its first packet is read the same way, so QUIC stays fast and ad servers are still stopped. Answers that differ between apps (a server only browsers reach, for stand-ins) are never kept in Android's shared DNS cache, so one app's answer can't reach another. Firefox is told to use the phone's DNS instead of its own. |
| **Ads inside web pages (HTTPS filtering)** | On by default, with its own switch. For browsers (Chrome, Chromium-based browsers, Firefox): after you install Aspida's own certificate once, Aspida opens the browser's encrypted connections itself, checks the real site's certificate like a browser does, removes ad requests (uBlock / EasyList / AdGuard rules with addresses, file types and sites), removes tracking parts from links, skips redirect pages, hides empty ad boxes and cookie pop-ups with CSS, and blocks ads inside videos on many sites. Pages a site saves on the phone to open faster later are cleaned the same way. Banks, payments and government sites, your own list of sites, and any site whose certificate can't be checked are never touched. A browser that doesn't trust the certificate is left alone automatically. The certificate's key stays inside the app. |
| **Advanced hiding** | Like uBlock: boxes hidden by their text ("Sponsored"), parent boxes, styles; also boxes that appear later. |
| **Encrypted DNS guard** | Apps can't get around the blocking with their own encrypted DNS (DNS over HTTPS by name or by address, DNS over TLS, DNS over QUIC): they fall back to the phone's DNS, which Aspida filters. Filtered browsers keep their secure DNS, answered by Aspida with the same blocking. Android's Private DNS is not touched. |
| **Stand-in files** | Like uBlock: a blocked file that a page waits for (a video player's ad system, ad slots, analytics, tiny images, silent media) gets a harmless stand-in, so the page and its video keep working. Servers a list blocks but some sites need are reached by filtered browsers only through Aspida's page rules; other apps keep them blocked. |
| **Pop-up ads** | Pop-up, pop-under and tab-under ad tabs are stopped before they open (the lists' pop-up rules, checked in the page). |
| **Page scripts and HTML cleaning** | With HTTPS filtering, the lists' page scripts run too (Aspida's own version of 81 kinds: reject cookie notices, consent cookies, anti-adblock, pop-ups, video-ad data, link fixes), and HTML rules ($$) take ad scripts out of pages before the browser gets them. Plain JavaScript from lists is never run. |
| **VPN (WireGuard)** | Keep several servers: add them from a `.conf` file, by pasting or by scanning a QR code, rename them and switch with one tap (also from Home). Send all apps, only chosen apps, or all but chosen apps through the tunnel; always, or automatically on untrusted Wi-Fi and mobile data. Kill switch per app, all DNS through the tunnel. If the WireGuard server stops answering, Aspida notices within about 20 seconds and starts a fresh connection on a new port (reconnecting everything only if that fails); the debug log records what was reachable at that moment. Works on networks that only take small packets (like some mobile networks): tunnel packets are sized to fit. When the phone switches between Wi-Fi and mobile data, everything stops and starts again on the new network. |
| **App Auditor** | Every app with its sensitive permissions, the tracker libraries found in its code (AdMob, Firebase Analytics, AppsFlyer, Facebook SDK, … over 80) and when it last used the camera, microphone or location. |
| **Log** | Every connection and DNS lookup, per app, with what was blocked and why (can be turned off). Kept in memory only (the last few thousand lines, a few MB at most), never written to storage. |
| **Statistics** | Ads blocked, data saved by ad blocking (an estimate), apps blocked, data per app. Kept across updates and restarts (one tiny file, saved at most every 15 minutes); reset in Settings. |
| **Update button** | Top right of Home: checks for a new Aspida and updates the block lists in one tap. A notification also tells you about each new version. |
| **Keeps running** | If battery saving could stop Aspida in the background, Home shows "Keep Aspida running": no battery limits, and Autostart on Xiaomi phones. |
| **Debug log** | Settings → About: one tap copies a short report (settings, network, WireGuard handshakes, DNS and connection times, why the VPN was rebuilt) to send when something is slow or broken. No keys and no visited sites. |

Nothing is sent anywhere: all filtering happens on the phone. Protection starts by itself with the phone,
and reconnects by itself when you move between Wi-Fi and mobile data.

<p align="center">
  <img src="store/screenshots/1.png" width="24%" alt="Home">
  <img src="store/screenshots/2.png" width="45%" alt="VPN and Ad block">
</p>
<p align="center">
  <img src="store/screenshots/3.png" width="45%" alt="Firewall and App Auditor">
</p>

## Download

Get the newest APK from [Releases](https://github.com/polemarxos/Android-Aspida/releases/latest):
`Aspida-arm64-v8a.apk` fits almost every phone. Android 10 or newer.
Once installed, Aspida finds and installs new versions by itself.

## Using it

1. Tap the shield on the home screen and allow Aspida to be the VPN.
2. **Apps**: tap the Wi-Fi or mobile icon of an app to block it there.
3. **VPN**: add a server (*File*, *Paste* or *Scan QR*), choose *Always* or *Auto*, and which apps use it.
   With several servers, rename them with ⋮ and switch by tapping one (or from the *Server* button on Home).
4. **Ad block**: switch categories on or off, choose lists, add your own domains, test a domain.
   *Settings → Update block lists* fetches the newest lists (they also update every week).
5. **Apps → Auditor**: see each app's permissions and trackers. To also see when apps last used the camera,
   microphone or location, give Aspida this permission once from a computer (USB debugging on):
   `adb shell pm grant com.polemarxos.aspida android.permission.GET_APP_OPS_STATS`

Tips:
- For the strongest protection, make Aspida the *Always-on VPN* and turn on *Block connections without VPN*
  (Settings → VPN → Aspida).
- Turn **Private DNS** off in the Android settings: otherwise Android sends name lookups encrypted around Aspida
  (Aspida warns you when it's on).
- On Xiaomi / HyperOS: allow *Autostart* (Settings has a button for it) and set battery saver to *No restrictions* for Aspida.

## How it works

The app (Kotlin, Jetpack Compose) creates the VPN interface; the network engine (`native/`, Go) reads every
packet from it:

- New connections are matched to the app that opened them (`ConnectivityManager.getConnectionOwnerUid`) and
  dropped (with a reset) if the app is blocked on the current network.
- DNS lookups go to a virtual DNS server inside the VPN; blocked names get `0.0.0.0` / `::` back, the rest
  are passed to the chosen DNS server (through the tunnel when WireGuard is on).
- The first packet of every TCP connection is checked for a TLS ClientHello; a listed server name ends the
  connection.
- Allowed packets go to [wireguard-go](https://git.zx2c4.com/wireguard-go) when the tunnel is on, or else to
  a user-space TCP/IP stack ([gVisor](https://gvisor.dev) netstack) that opens normal sockets for them.
  Aspida's own sockets are outside its VPN, so they reach the network directly.

## Building

Needs JDK 17, the Android SDK with the NDK, and Go 1.26+.

```
./gradlew assembleRelease        # builds native/ for all ABIs first (native/build.sh)
./gradlew testDebugUnitTest      # app tests
./gradlew testDebugUnitTest -Pscreenshots --tests '*StoreScreenshots*'   # store/screenshots/1-3.png
cd native && go test ./engine/   # engine tests (firewall, DNS, SNI, WireGuard and split tunneling end to end)
ASPIDA_LISTS=/path/to/lists go test -run TestRealLists -v ./engine/   # check the real lists
./gradlew testDebugUnitTest -Pscreenshots --tests '*LayoutCheck*'   # every screen at 320 dp, 130 % text
```

Every push to `main` is built and tested by GitHub Actions; a new version in `app/build.gradle.kts`
(with a section in `CHANGES.md`) is released automatically.

Signing: the key in `keystore/` is used unless the secrets `SIGNING_KEYSTORE_BASE64`,
`SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS` and `SIGNING_KEY_PASSWORD` are set.
