# TODO

## Verify on a phone
Done: new-device alert and notification, new-port alert, **Mark ports
reviewed**, device label dialog, **Find subnets** (own subnet only), **Ask NVD**,
naming, renaming and deleting a network, Android 14 scan and notification prompt, **Check Wi-Fi
security** (Android 14, and the refusal message on Android 10).

- [ ] Name an existing unnamed list and check that trust settings move with it
- [ ] Switch between two named networks, and recognise a known Wi-Fi
- [ ] Scan a different subnet
- [ ] Evil twin warning with a second access point
- [ ] A shared report arriving intact in another app; history after real changes
- [ ] DNS monitor with Private DNS on
- [ ] Gateway or DNS change warning
- [ ] A scheduled scan over several hours, and after a restart
- [ ] Port-forward audit against a router with UPnP on

## Verify on a phone (new)
- [ ] App lock, at start and after time away
- [ ] Home screen widget, after a manual and a scheduled scan
- [ ] Save as PDF, and Open admin page
- [ ] Detected subnet size

## Next features (no root)
- [ ] Show per-app connections in the monitor (needs a full packet stack)

## Root-only ideas
- [ ] ARP scan with MAC address and vendor, and track devices by MAC
- [ ] SYN scan and OS detection (bundled Nmap)
- [ ] Packet capture (this phone and hotspot clients)
- [ ] ARP spoofing detection
- [ ] Firewall rules for the phone and its hotspot

## Known gaps
- [ ] Subnets larger than `/22` are not offered; on such a network it starts at
  `/24`
- [ ] Lists of overlapping subnets are kept apart
- [ ] A changed lease is only followed for devices with their own hostname
- [ ] A closed port stays listed until a second scan misses it
- [ ] A changed IPv6 DNS address can raise a harmless warning
- [ ] CVE lookup covers only a few products and has no retry button

## Before a release
- [ ] Release signing key (the APK currently uses debug keys)
- [ ] Choose a final application ID (now `dev.subnetra.subnetra`)
- [ ] Add the Android 17 local network permission when targeting SDK 37
- [ ] CI to run analyze and tests
- [ ] Screenshots for the README, with no real network details
- [ ] SECURITY.md and contributing notes

## Out of scope
Password guessing and exploit features. This is a defensive tool.
