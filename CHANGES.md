# Changes

## 1.6.8
- **WireGuard comes back much faster** when the server stops answering: if apps send something for about 20 seconds and nothing comes back, Aspida moves WireGuard to a new port and greets the server from it at once, without restarting anything else. If that doesn't help, it reconnects everything 30 seconds later.
- **Debug log: "WireGuard drops"**: each time the server stops answering, Aspida checks at once whether the server still answers a ping and a connection, whether the internet outside the VPN works, and how fast WireGuard comes back after reconnecting. This shows where the problem is.

## 1.6.7
- **Apps and phone** (AdGuard DNS filter) now works in browsers too, not only in apps. Its exceptions still never undo the other lists' blocks, and servers browsers need for harmless stand-ins keep working.
- **Hidden trackers (CNAME)**: in browsers Aspida filters, a site's own name that really points to a tracker company (e.g. "data.shop.com" → a tracking company's server) is now caught, as uBlock Origin does in Firefox. Only the files a page loads from it are blocked, never the page you open, so links in emails and offer pages still work.

## 1.6.6
- **New group "Apps and phone"** with the **AdGuard DNS filter** (on): blocks ad servers used by apps and games, trackers, and the phone maker's usage data (Xiaomi, Samsung, OPPO, vivo and others). It works in apps and in browsers Aspida doesn't filter; browsers whose pages Aspida filters keep exactly uBlock Origin's lists. Its own exceptions never undo a block from the other lists.
- **Plain web (HTTP, port 80)**: ad servers are now stopped by the name in the request too, as encrypted connections already were, even when an app found the address on its own.
- **Fixed**: right after a browser had reached an ad server (to get a harmless stand-in), other apps could reach the real server for a minute or two, because Android shares DNS answers between apps. Such answers are no longer kept.

## 1.6.5
- **Simpler Home screen**: the "HTTPS ad blocking" switch is gone. Blocking ad servers in encrypted connections now simply follows the **Ad Blocking** switch (it never needed the certificate).
- "Ad blocking" is now written "Ad Blocking".

## 1.6.4
- **Block lists now match uBlock Origin's**, in the same groups:
  - **Built-in**: uBlock filters (ads, privacy, bad sites, quick fixes, fixes for broken pages);
  - **Ads**: EasyList, AdGuard Mobile Ads;
  - **Privacy**: EasyPrivacy;
  - **Multipurpose**: Peter Lowe's list;
  - **Cookie notices**: EasyList/uBO and AdGuard/uBO;
  - **Annoyances**: EasyList, AdGuard and uBlock annoyances;
  - **Regions, languages**: Greek AdBlock Filter.

  The old lists (AdGuard DNS filter, AdGuard Tracking, Fanboy and others) are removed, and their downloads deleted. Lists that are made of several files (like uBlock's) are downloaded whole. Aspida's own small list is always on.
- **Almost every rule in these lists now works**:
  - rules that **remove tracking parts from links** (`removeparam`);
  - rules that **skip redirect pages** and go straight to the real link (`urlskip`);
  - rules that **change a page's security settings or text** (`csp`, `permissions`, `replace`);
  - rules for **one target site, one request method or one server address** (`to=`, `method=`, `ipaddress=`, `strict1p`).
- **Hiding rules** that remove an attribute or class, hide everything else on a page, or apply only on some screen sizes now work.
- **About 45 more page scripts**, the ones these lists use (81 in all):
  - editing a site's data before it reads it (JSON, video playlists, video-ad lists);
  - fixing links that go through ad redirects;
  - stopping auto-refresh;
  - hiding the signs anti-adblock scripts look for.
- **Stand-in files, like uBlock**: when the lists block a file that a page waits for, Aspida now answers with a harmless stand-in instead of nothing. Examples: Google's video-ad system (the video then plays without ads), ad slots, analytics, tiny images and silent sound or video. Before, some video players waited forever.
- **Ad servers that some sites need**: when a list blocks a whole server but makes an exception for a few sites (often a video player's ad system), Aspida's filtered browsers now go through Aspida's page rules for that server, as uBlock does. Everything on it stays blocked except what an exception allows, and Aspida doesn't even connect to the server unless a request to it is allowed. Other apps still have these servers blocked by name, exactly as before.
- Hiding inside sealed parts of pages (`:shadow()`), rules that check a request's headers, and the last page scripts in your lists now work: **every rule in your lists is used** except the ones skipped on purpose (rules that would block too much, rules cancelled by other rules, and rules Aspida doesn't need).
- **Faster, lighter browsing**: browsers open several connections to a site at once and drop the extras. Aspida had already connected to the real server for each one and threw that work away. It now keeps those connections for a few seconds and gives them to the browser's next connection to the same site, so pages load a little faster with less data and battery.
- **Apps can't get around the blocking with their own encrypted DNS** any more:
  - DNS over HTTPS by name (dns.google, cloudflare-dns.com, …) or straight to a DNS server's address (8.8.8.8, 1.1.1.1, …);
  - DNS over TLS (port 853);
  - DNS over QUIC.

  Apps then use the phone's normal DNS, which Aspida filters. Filtered browsers (like Firefox with "Max protection") keep their secure DNS: Aspida answers it itself, with the same blocking. Web pages (ad scripts) that try to use encrypted DNS themselves are stopped. Android's own Private DNS setting is not touched.
- **Blocked requests now fail, as in uBlock**: a blocked script or style sheet fails to load, and a blocked data request gets a network error, instead of an empty answer. Pages and ad scripts see it as blocked, not as "loaded" (where a page needs something, the lists give it a stand-in). Blocked pages still show Aspida's notice, and blocked images and frames stay empty. (Scripts fail with an error status rather than a broken connection: Firefox kept retrying those, and that stopped videos on a big video site in a test build.)
- **Ad boxes added after the page loads are hidden too**: Aspida's page script watches for new boxes and applies the lists' hiding rules for every site to them, as uBlock does.
- **Blocked ad frames are hidden**, as uBlock does: an ad frame whose server is blocked no longer leaves an empty box with the browser's "Unable to connect" page in it.
- **QUIC that Aspida can't read is sent back to normal HTTPS**: older Google ad and video SDKs (and some tricks) use QUIC versions whose server name Aspida can't check. Those connections are now refused, so the app falls back at once to normal HTTPS, where the server name is checked. Normal QUIC is not affected.
- Debug log: when a browser drops a connection during the handshake, the log now says why (usually it used another connection that was ready first, which is normal).
- **Fixed**: some list rules that only say *how* to block (`redirect-rule`) were treated as blocking rules on their own. That could break pages that uBlock leaves alone.
- **Fixed**: exceptions that only turn a stand-in off (`@@…$redirect-rule`) let Google's ad script through on some sites. Now the ad script stays blocked there, as in uBlock.
- **Fixed**: rules with `$` or `,` inside a regular expression were read wrongly and skipped.
- **Fixed (important)**: pattern rules (regular expressions) meant only for some sites were applied on every site (since 1.6.2). About 140 such rules in the lists could block files on sites they were never meant for, for example a video site's cookie-consent script, so in the EU its videos never started.
- **Fixed**: pages a site keeps on the phone to open faster later (with its "service worker") showed ads, because that copy reached the browser without Aspida's page scripts and hiding rules. Now that copy is filtered too. Private windows were not affected.
- Your statistics are kept.

## 1.6.2
- **Video ads before videos**: some players, when they think an ad blocker is on, ask a different ad server each time (a new name every day), so no list can name it. Aspida now blocks the video-ad request itself (`/v1/vast.php?` to another site's server), whatever server it goes to.
- **Pop-under ad tabs** from the same rotating servers are blocked too (also when opened through a hidden link), and a blocked page that a site opened by itself closes on its own.
- **Tab-unders stopped**: some sites, when you tap a link, open that link in a new tab and send the tab you were on to an ad. Aspida now spots this and simply opens the link in the same tab; the trip to the ad is cancelled.
- **Pop-up ad tabs are not opened at all** (like uBlock): Aspida's page script checks every new tab a page tries to open (`window.open`, or a hidden link clicked by a script) against the lists' pop-up rules and does nothing for ads. Before, the ad was blocked but an empty "Blocked" tab could stay open, because a browser lets a page close only tabs it opened itself.
- **Pop-up ad rules now work**: rules written for pop-up and pop-under ad tabs (2,700+ in EasyList, more in other lists) are used when a site opens a new tab or sends you to another site. Before, Aspida skipped them all. Pages you open yourself are never affected, and rules too broad to be safe (e.g. "every pop-up from this site") are still skipped.
- **Sites no longer notice the ad blocker as easily**: hiding rules meant for every site now switch on a moment after the page starts, as uBlock does. Many sites check for a blocker in their first instant; until now they saw Aspida, and some then served ads from servers that change every day (no list can block those). Rules written for a specific site still apply at once.
- **Advanced hiding** (like uBlock): rules that hide boxes by their text ("Sponsored", "Advertisement"), go up to a parent box, check a style, or use XPath (`#?#`, `#$?#`, `:has-text()`, `:contains()`, `:upward()`, `:matches-css()`, `:min-text-length()`, `:xpath()`) now work, also for boxes that appear later. About 2,000 more rules in your lists.
- Hiding rules with `{` inside quotes, `denyallow=` rules (block a site's scripts except from listed servers), `$popunder`, and HTML rules with `:contains()` are used.
- New page scripts: no-eval, no-WebRTC, anti-adblock-detector fakes (BlockAdBlock, FuckAdBlock, PopAds), and hiding inside shadow DOM parts of pages.
- **Pattern rules** (`/regular expression/` rules in the lists) are used.
- Site CSS rules written as `##element {style}` are used.
- **New list: uBlock filters** (uBlock Origin's own ad list), on by default under Ads.
- **New list: Greek AdBlock Filter** (ads on Greek and Cypriot sites), under Ads; on by default when the phone is in Greek.
- Rules meant only for some browsers or blockers (`!#if … !#endif` in a list) are skipped as they should be, and uBlock's `:style()` and `:remove()` rules are used.

## 1.6.1
- **Fixed: connections Aspida stopped (ad servers, blocked apps) stayed in its connection table for up to 30 minutes.** After heavy browsing that meant thousands of dead entries, more memory and a little more work for every packet. They now leave within about a minute.
- **Mobile data that doesn't tell its packet size**: Aspida now assumes a safe size (1280), so the tunnel can't stall with "message too long".
- **Home: "Keep Aspida running"**: turns off battery limits (Allow) and, on Xiaomi phones, opens the Autostart list to turn Aspida on. Each step shows "Done" once done; the card goes away when both are done (some phones reset the battery setting after a restart, so allowing it once is enough).
- Turning Aspida on (or changing a setting) while a restart was already waiting no longer builds the VPN twice.
- Firefox account and sync connections (no ads) go straight through instead of being filtered.
- Debug log: the same problem repeated is shown once with a count; open connections are broken down (finished, stopped by Aspida).

## 1.6.0
- **AdGuard Base list removed**: it broke many sites. If it was on, it is turned off and its download deleted.

Ads inside web pages (needs HTTPS filtering):
- **Page scripts from the lists now run**: about 8,000 rules that click "Reject" on cookie notices (Google too), set consent cookies, stop anti-adblock walls, pop-ups and many video-ad scripts. Aspida has its own version of the 35 most used kinds (about 95% of all such rules); plain JavaScript from lists is never run. Works with sites' security rules (CSP) without weakening them.
- **HTML cleaning ($$)**: ad and anti-adblock scripts are taken out of pages before the browser gets them.
- **More hiding rules**: about 3,000 "advanced" rules that only need `:has()` (which browsers now understand) are used.
- **Fixed: 103 sites (google.com, bing.com, airbnb.com, disqus.com, …) got no hiding at all**, because an exception for one page of a site (like Google's reCAPTCHA page) was read as one for the whole site.
- **Fixed: rules the lists cancel with `$badfilter` are no longer used** (they could block things wrongly).
- Rules for `www.example.*` (every country domain of a site) now match.
- **EasyList Cookie List** is now on by default.
- A browser closing a connection it no longer needs no longer counts as "doesn't trust the certificate", so filtering stays the same on every load (before, some parts of a site were filtered on the first load and not after a refresh).
- Pages that a list sets cookies on and reloads are reloaded at most once.
- Connections to blocked ad servers in filtered browsers close at once (they were kept open for 20 seconds).
- Debug log: each filtered page shows how many hiding rules, page scripts and removed elements it got.

## 1.5.8
- **Local Network Protection** (Home, on by default): local devices (TV, printer, NAS) go through the tunnel and can't be reached, except on Wi-Fi you trust. Off: local devices can be reached on every network. Your internet always stays in WireGuard; only the fixed home-network address ranges are opened (never what a Wi-Fi claims is local), and the VPN's own DNS and networks always stay in the tunnel.
- Aspida reads the Wi-Fi name also when you open the app (Android hides it from background apps unless Location is "Allow all the time"); Home asks for "Allow all the time" when trusted Wi-Fi needs it.
- **Trusted networks** button under it opens the new "Trusted Wi-Fi" card on the VPN tab (also used by the Auto tunnel mode).
- Clearer text for the Auto tunnel mode.
- New installs: "Use the tunnel" starts on Always once you add a WireGuard server (your current choice is kept).
- The power button is animated: it glows and spins while starting, sends out a wave when protection turns on, and fades back to grey when it turns off.

## 1.5.6
- Fixed: when the network changed twice quickly (for example Wi-Fi off and mobile data coming up), Aspida could turn itself off with the error "… was cancelled". The restart now always finishes, and the newer network is checked right after.

## 1.5.5
- Same as 1.5.4, with a new version number so phones that had a 1.5.4 test build get it as an update.

## 1.5.4
- **Open Settings** opens Android's Settings and copies the search word ("CA certificate" in the phone's language): paste it in the search box at the top to get to the certificate screen.
- **HTTPS filtering has its own switch now** (on). Turn it off if you don't want to install the certificate: the steps and the Home hint go away. Once the certificate is installed, filtering starts by itself.
- Fixed: WebSockets (live chats, notifications on sites) in filtered pages could stop.
- Firefox: a browser is set aside only when it refuses the certificate on several sites and accepted it on none; one site refusing (or an older refusal) no longer stops filtering for the whole browser. "Try again" button on the warning.
- Now on by default (unless you turned them off yourself): AdGuard Tracking Protection (blocks error trackers like Sentry and Bugsnag) and AdGuard Cookie Notices (cookie pop-ups).
- Fixed: some sites lost their whole look (no styles or pictures), because a rule meant only for pop-up windows was used as a rule for every file.
- **Home:** the "HTTPS ad blocking" switch is now on the Home screen. The "More blocking" card is gone, and so are "Block QUIC" (not needed: ads over QUIC are blocked by name) and "Stop apps' own DNS" (browsers like Firefox stopped loading pages with it).
- Settings: the title is readable again in dark mode.
- Debug log: shows step by step what happens to filtered browser connections, with the last 40 one by one.

## 1.5.3
- Fixed: "Open Settings" did nothing on some phones. It opens the security settings again, and the card shows the exact way from there (in Greek on Greek phones): More security settings → Encryption & credentials → Install a certificate → CA certificate.
- Only real browsers are filtered (download managers and other apps that open links are left out).

## 1.5.2
- Home: the "Block ads inside web pages too" hint is now right under the protection status, at the top.

## 1.5.1
- **Open Settings** now goes straight to "Encryption & credentials" where the phone allows it; otherwise the word to search for (in the phone's language) is copied, ready to paste in Settings' search.
- **Home** shows a hint to set up ad blocking inside web pages until it's done ("Not now" hides it).
- **Update notifications:** while protection runs, Aspida checks twice a day and notifies you once about each new version (switch in Settings → Updates).

## 1.5.0
- **Ads inside web pages (HTTPS filtering):** new in Ad block. Install Aspida's certificate once (two guided steps) and Aspida removes ads, empty ad boxes, cookie pop-ups and many video ads inside pages in Chrome, Chromium-based browsers and Firefox. It uses the full AdGuard and EasyList rules, not only the server names. Banks, payments and government sites are never touched, and you can add your own.
- **Browsers can't get around ad blocking any more:** their own encrypted DNS (like Firefox's "DNS over HTTPS") is stopped, so every lookup is checked. New switch "Stop apps' own DNS" in Ad block (on).
- Log: an HTTPS connection now shows once, with its server name (it showed twice before), and ads removed inside pages show their address.

## 1.4.8
- **Data saved:** new Home tile with about how much data ad blocking saved you (an estimate: about 30 KB per blocked ad). Data moved to its own wide tile below.
- The notification now shows only "Data saved: about …".

## 1.4.7
- Home: the "Connections blocked" tile is now called "Apps blocked" (connections stopped because you blocked an app in Apps).

## 1.4.6
- **WireGuard reconnects by itself** when its connection dies silently (no handshake for 4 minutes while sending, or much sent and nothing coming back for a minute). The debug log's history shows when and why.
- Debug log: a burst of unanswered DNS lookups is now one line, so other problems stay visible.

## 1.4.5
- **Shield icon in Apps:** each app now has a shield before the Wi-Fi and mobile icons. Shield = protected by Aspida; crossed shield = the app skips Aspida completely and connects directly (no VPN, WireGuard, firewall or ad blocking). Tap it to switch.
- New "Skip Aspida" filter in Apps shows all apps that skip Aspida.
- The extra "Skip Aspida completely" card in the VPN tab is gone: it's set in one place, Apps.
- Split tunneling no longer lists apps that skip Aspida completely (they never reach the tunnel anyway).

## 1.4.4
- **Skip Aspida completely:** new card in the VPN tab to pick apps that connect directly, as if Aspida were off (no VPN, WireGuard, firewall or ad blocking). The same switch is in each app's page in Apps, now called "Skip Aspida completely".

## 1.4.3
- **Android Auto works with Aspida on.** Android Auto refuses to connect to the car while any VPN covers it ("error 21"), even with WireGuard skipped. It now skips Aspida's VPN completely ("Skip the VPN" in Apps; you can change it there).

## 1.4.2
- **Update button** at the top right of Home: one tap checks for a new Aspida and updates the block lists. It keeps going if you close the window.

## 1.4.1
- Faster reconnect after a network switch: WireGuard now goes out on exactly the new network, so it doesn't lose its first tries on the old one (your log showed up to 20 seconds without DNS answers right after switching to Wi-Fi).

## 1.4.0
- **New way of switching networks (your idea):** when the phone moves between Wi-Fi and mobile data, Aspida stops everything (VPN, ad blocking, firewall, WireGuard), lets Android switch freely, and starts everything again as soon as the new network works. The notification shows "Waiting for the network…" meanwhile.
- Aspida now watches the real networks itself (Android sometimes reported Aspida's own VPN as the main network, so switches were missed).
- If there is no network 3 seconds after Wi-Fi goes, Aspida asks Android for mobile data.

## 1.3.11
- Fixed: Android sometimes reported Aspida's own VPN as the "main network". Aspida followed it, so it kept using mobile data's packet size on Wi-Fi and could tell Android the VPN runs over itself. It now ignores its own VPN and follows only Wi-Fi or mobile data.

## 1.3.10
- Aspida now follows only Android's "main network" updates when deciding to rebuild the VPN. The extra check added in 1.3.9 could disagree with them and move the VPN back to mobile data right after Wi-Fi connected; it is removed.
- The debug log lists every network the phone has (Wi-Fi, mobile data) with Android's own "working" check, and which one Aspida follows.

## 1.3.9
- **Wi-Fi off → mobile data:** if no network takes over within 3 seconds, Aspida asks Android for mobile data. It also checks every few seconds that the VPN is built on the network the phone really uses, and rebuilds it if a switch was missed.
- Apps that skip the tunnel no longer try IPv6 on a network without IPv6 (Google Play was failing many times before using IPv4).
- The network's packet size and IPv6 are followed live when they change.
- The debug log now lists network changes (Wi-Fi, mobile data, lost) with the time.

## 1.3.8
- **Fixed: no internet through WireGuard on some mobile networks.** Your debug log showed it: the mobile network only takes smaller packets (MTU 1280), so big packets from the tunnel were refused while WireGuard still looked connected. Aspida now fits the tunnel's packets to the network: web connections use smaller pieces, and anything still too big is split instead of dropped.
- The debug log shows the network's MTU too.

## 1.3.7
- **Debug log** in Settings → About, with a copy button: settings, network, WireGuard handshakes, DNS and connection times, and the last times the VPN was rebuilt and why. No keys and no list of visited sites.
- **WireGuard reconnects less:** a short hop to mobile data and back (like Xiaomi's dual acceleration) no longer rebuilds the VPN, and automatic mode no longer flips the tunnel when the phone briefly doesn't report the Wi-Fi name.
- **Faster without IPv6:** when the network or the server has no IPv6, apps get only IPv4 addresses, so they don't try IPv6 first.

## 1.3.6
- **Faster loading when IPv6 isn't available** (for example a VPN server without IPv6): browsers trying QUIC over IPv6 are now told "no" at once and switch to IPv4, instead of waiting.

## 1.3.5
- **QUIC is allowed again, and checked.** Aspida now reads the site name in QUIC (HTTP/3) connections, the same way it does for HTTPS, so apps and browsers keep using fast QUIC and ad servers are still stopped.
- "Block QUIC" is now off by default. You can still turn it on in Ad block.

## 1.3.4
- **QUIC is no longer shown as "blocked".** Apps and browsers simply use normal HTTPS instead; these lines don't count as blocked connections any more and show as "QUIC → HTTPS" in the log.
- **No more waiting:** QUIC is now refused at once, so Firefox, Messenger and others switch to HTTPS immediately instead of after a pause.
- **Ad blocking in Firefox:** Firefox is told to use the phone's DNS instead of its own encrypted DNS (Firefox's official signal), so its ads are blocked like in other apps and the log shows names instead of addresses.

## 1.3.3
- **Fixed: no internet after switching between Wi-Fi and mobile data.** When the phone moves to another network, Aspida now restarts its VPN by itself (about a second): the WireGuard server is looked up again for the new network and every app reconnects at once.

## 1.3.2
- The log is **on by default** again. It stays in memory only and never grows past a few MB (the newest few thousand lines). You can still turn it off in the Log tab.

## 1.3.1
- **Statistics are kept** when Aspida updates, the phone restarts or protection is turned off. Home shows since when they count; Settings → Statistics can reset them.
- Clearing the log no longer resets the statistics.
- Less writing to the phone's storage: the log is only ever kept in memory, the statistics file is tiny and saved at most every 15 minutes, and block lists that haven't changed are not downloaded again.

## 1.3.0
- **Several WireGuard servers**: keep as many as you like, **rename** them (VPN tab → ⋮ next to a server) and switch at any time.
- Quick **server switcher on Home** when you have more than one server; the tunnel reconnects to the new one.
- Server names can be in any language (Greek too).
- Menus stand out better from the cards behind them.

## 1.2.1
- Settings: new **Update block lists** button, with when they were last updated.
- Shorter, simpler texts everywhere.
- Small layout fixes.

## 1.2.0
- New **VPN tab** (instead of the WireGuard tab), in sections: status with Connect / Disconnect, when to use the tunnel, servers, split tunneling, kill switch and DNS.
- **Split tunneling**: all apps, only the apps you choose, or all apps except the ones you choose go through WireGuard. The others still get the firewall and ad blocking.
- **Automatic tunnel**: on Wi-Fi networks you haven't marked as trusted, and (if you like) on mobile data. Knowing the Wi-Fi name needs Android's location permission; Aspida doesn't use the location.
- **Scan QR code** to add a WireGuard server.
- Kill switch per app: apps in the tunnel never leave outside it; all DNS lookups go through the tunnel while it is on.
- **Ad block by category, like AdGuard**: Ads, Trackers, Social widgets, Annoyances, with AdGuard and EasyList lists only (StevenBlack, HaGeZi and OISD removed). Each list shows how many servers Aspida can block with it.
- Lists written for browsers are now read correctly: whole-server rules with options (third-party, popup, …) count, rules for parts of pages and "don't hide" exceptions no longer do. Third-party-only rules never block sites you open yourself (facebook.com, google.com, …).
- **The log is off by default**, with a switch in the Log tab. When it's off nothing is recorded; the counters on Home are kept.
- **Starts with the phone** whenever "Start with the phone" is on (the default), with a shortcut to Xiaomi's Autostart setting.
- Small screens and large text: fixed cut-off and squeezed buttons, chips and labels.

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
