<p align="center"><img src="docs/icon.png" width="128" alt="Aspida icon"></p>

# Aspida

**Firewall, ad blocker and WireGuard VPN for Android, in one app, without root.**

*Aspida* (ασπίδα) is the round shield of the ancient Greek hoplites.

Android lets only one VPN app run at a time, so a firewall (like NetGuard), an ad blocker (like AdGuard)
and WireGuard normally can't be used together. Aspida does all three in a single VPN on the phone:

| | |
|---|---|
| **Firewall** | Block any app on Wi-Fi and/or mobile data. New apps can start blocked. Apps that don't like VPNs can skip it. |
| **Ad blocker** | Ads, trackers and malware servers are blocked by name, with well-known lists (AdGuard DNS filter, StevenBlack, HaGeZi, OISD) and your own domains. |
| **HTTPS ad servers** | Encrypted connections announce the server's name. Aspida reads it (without decrypting anything) and stops connections to listed servers, even when an app looks names up on its own. QUIC can be blocked so apps use HTTPS that can be checked. |
| **WireGuard** | Import your `.conf` file and send *all* traffic through your own server or VPN provider. Firewall and ad blocking keep working inside the tunnel. Kill switch: nothing leaves the phone outside it. |
| **Log** | Every connection and DNS lookup, per app, with what was blocked and why, and the data each app sent and received. |

Nothing is sent anywhere: all filtering happens on the phone.

## Download

Get the newest APK from [Releases](https://github.com/polemarxos/Android-Aspida/releases/latest):
`Aspida-arm64-v8a.apk` fits almost every phone. Android 10 or newer.
Once installed, Aspida finds and installs new versions by itself.

## Using it

1. Tap the shield on the home screen and allow Aspida to be the VPN.
2. **Apps**: tap the Wi-Fi or mobile icon of an app to block it there.
3. **WireGuard**: *Import file* (or *Paste*) your configuration, then turn on *All traffic through WireGuard*.
4. **Ad block**: choose lists, add your own domains, test a domain.

Tips:
- For the strongest protection, make Aspida the *Always-on VPN* and turn on *Block connections without VPN*
  (Settings → VPN → Aspida).
- Turn **Private DNS** off in the Android settings: otherwise Android sends name lookups encrypted around Aspida
  (Aspida warns you when it's on).
- On Xiaomi / HyperOS: allow *Autostart* and set battery saver to *No restrictions* for Aspida.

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
cd native && go test ./engine/   # engine tests (firewall, DNS, SNI, WireGuard end to end)
```

Every push to `main` is built and tested by GitHub Actions; a new version in `app/build.gradle.kts`
(with a section in `CHANGES.md`) is released automatically.

Signing: the key in `keystore/` is used unless the secrets `SIGNING_KEYSTORE_BASE64`,
`SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS` and `SIGNING_KEY_PASSWORD` are set.
