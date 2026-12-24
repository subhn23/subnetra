# TODO

## Verify on a phone
Done: new-device alert and notification, new-port alert, **Mark ports
reviewed**, device label dialog, **Find subnets** (own subnet only), **Ask NVD**,
naming a network, Android 14 scan and notification prompt, **Check Wi-Fi
security** (Android 14, and the refusal message on Android 10).

- [ ] Name an existing unnamed list and check that trust settings move with it
- [ ] Switch between two named networks, and recognise a known Wi-Fi
- [ ] Scan a different subnet
- [ ] Gateway or DNS change warning

## Next features (no root)
- [ ] Wazuh export (JSON), with sample detection rules
- [ ] Router port-forward audit through UPnP
- [ ] Scheduled background scans
- [ ] Evil twin warning: known Wi-Fi name with new hardware or weaker security
- [ ] DNS tampering check against a trusted resolver
- [ ] MITRE ATT&CK tags on findings
- [ ] Scan history and timeline
- [ ] Report export (PDF or CSV)
- [ ] Security score and trend
- [ ] This phone's traffic monitor (VPN service)
- [ ] Rename or delete a saved network

## Root-only ideas
- [ ] ARP scan with MAC address and vendor, and track devices by MAC
- [ ] SYN scan and OS detection (bundled Nmap)
- [ ] Packet capture (this phone and hotspot clients)
- [ ] ARP spoofing detection
- [ ] Firewall rules for the phone and its hotspot

## Known gaps
- [ ] Only `/24` subnets are supported
- [ ] Devices are tracked by IP, so a changed lease can look like a new device
- [ ] A port that misses one scan can be reported as new on the next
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
