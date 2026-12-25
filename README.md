# <img src="docs/icon.png" width="48" alt=""> Subnetra

*subnet* + *netra* (eye): an Android app that finds the devices on your network
and points out risky open ports. A blue-team learning project, built with
Flutter and [Sutra UI](https://github.com/subhn23/sutra_ui).

**Scan only networks you own or have written permission to test.**

## Screenshots

All data shown is made up.

<p>
  <img src="docs/screenshots/scan.png" width="260" alt="Scan a network">
  <img src="docs/screenshots/devices.png" width="260" alt="Devices and their risk">
  <img src="docs/screenshots/device.png" width="260" alt="Open ports on one device">
</p>

<sub>Scan a network · Devices and their risk · Open ports on one device</sub>

## Features
- Device discovery on a private subnet from `/22` to `/30`, using ping and TCP
  connections
- Checks 18 common ports and suggests how to close risky ones
- Deep scan of one device on request: the first 1024 ports and other common
  service ports. Normal scans then also check what it found
- Pick another private subnet that your router can reach, from a list of
  known ones or by typing it, and choose its size
- Find subnets by probing common gateway addresses
- Results saved on the phone, with a trusted-device list
- Name each network (Home, Office, Cafe) and keep its devices separate. With
  location allowed, a Wi-Fi scanned before is recognised
- Alerts, in the app and as a notification, for devices not seen before and
  for ports newly opened on known ones
- Your own label for each device, and your own choice of type if the guess is
  wrong
- Opens a device's web admin page. Hold an address to copy it
- A summary of what changed since the last scan, and the time a scan has left
- Home screen widget with the High and Medium counts of the last scan
- Optional app lock with fingerprint or screen lock
- Starts at your network's real subnet size
- Leaves out ports a firewall answers for every address, which would otherwise
  list devices that are not there
- Accept an expected port on a device, so it stops counting as risk, and review all
  accepted ports under Tools
- Guesses each device's type, such as router, printer or camera
- Pull down on the device list to scan again
- Search devices by name, address, type or port, and sort by address, risk or
  newest

- Reads service banners, including POP3 and IMAP, and checks certificates,
  outdated TLS versions (down to SSLv3) and whether weak ciphers are accepted
- Notes when a banner itself mentions anonymous access, without logging in
- Finds announced services with mDNS and UPnP
- Warns when a Wi-Fi name you have scanned shows new hardware or weaker
  security, a possible evil twin (needs location permission)
- Rename or delete saved networks
- Warns when the gateway or DNS servers change
- Optional hourly scan of networks you choose, with a notification only when
  something changes
- Lists the router's port forwards through UPnP, without changing anything
- Checks the connected Wi-Fi for open, WEP, WPA, TKIP and WPS
- Optional CVE lookup for a detected product version
- MITRE ATT&CK technique on each risky port
- Security score, its trend, and a history of changes per network
- Shares a text or CSV report, or saves it as a PDF
- DNS tampering check using names with fixed, published addresses
- DNS monitor: a local VPN that lists the server names this phone looks up

Results stay in the app's private storage. Nothing is uploaded, except that when
you tap **Ask NVD** the product name and version go to `nvd.nist.gov`. This
product uses the NVD API but is not endorsed or certified by the NVD.

The Wi-Fi check needs location permission, because Android requires it.

## Limits
- Scheduled scans are off by default. Android decides when they run, often
  later than hourly. A scan is skipped unless the gateway, DNS servers and
  router match the saved network, but a look-alike network with a plain router
  could still match.
- Android hides MAC addresses, so devices are remembered by subnet and IP.
  A changed DHCP lease can look like a new device, and a device that takes a
  trusted address goes unnoticed unless its reverse DNS name differs.
- The evil twin check runs while the app is open. A copy that also fakes the
  hardware address and security would not be noticed.
- Unnamed scans of the same subnet share one list, so name networks you visit.
- Devices that ignore ping and every checked port are not found.
- The DNS monitor sees names only, not which app asked, and misses apps that
  use their own encrypted DNS. It replaces any other VPN while on.
- A passed DNS check does not prove every name is answered honestly.
- Versions come from banners, which can be hidden or wrong. A CVE match is a
  lead to verify, not proof.
- mDNS, UPnP, gateway and DNS checks apply only to the phone's own subnet.

## Build
Needs Flutter 3.47 or newer and the Android SDK.

```bash
flutter pub get
flutter test
flutter run
```

Regenerate the icons with `flutter test tool/make_icons_test.dart`.

## Licence
[MIT](LICENSE)
