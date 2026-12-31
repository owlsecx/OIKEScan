<h1 align="center">🦉 OIKEScan</h1>

<p align="center"><b>IKE / IPsec VPN Scanner & Analyzer</b><br/>
proposals · gateway fingerprint · aggressive mode · weak transforms · grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OIKEScan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Probe only VPN gateways you own or have written authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OIKEScan is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OIKEScan is an offline ike / ipsec vpn scanner & analyzer written in Go. IKE Aggressive Mode and weak transforms still show up on real gateways, and I wanted a small offline analyzer that fingerprints proposals, flags the bad ones, and grades the gateway — with a demo mode that never leaves the box. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

IKE Aggressive Mode and weak transforms still show up on real gateways, and I wanted a small offline analyzer that fingerprints proposals, flags the bad ones, and grades the gateway — with a demo mode that never leaves the box. That is OIKEScan.

— Khaled.s.Haddad

---

## ✨ Features

- **IKE / IPsec proposal** parsing and gateway fingerprinting
- Flags **Aggressive Mode** (in captured packets) and **weak transforms**
- Offline decode of captured IKE blobs, plus an authorised live probe mode
- Graded findings with ATT&CK tags; txt / md / json / csv / SARIF / HTML export
- Synthetic demo and self-test
- Standard library only — one static binary
- The probe reports only what the gateway really accepted, for IKEv1 Main Mode and IKEv2
- HTML report and comparison with an earlier report

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OIKEScan` from the
[v2.0.0 release](https://github.com/owlsecx/OIKEScan/releases/tag/v2.0.0):

```bash
chmod +x OIKEScan
./OIKEScan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OIKEScan.git
cd OIKEScan
go build -o OIKEScan .
./OIKEScan
# or install it into your Go bin directory:
go install github.com/owlsecx/OIKEScan@latest
```

---

## 🚀 Usage

```bash
# synthetic walkthrough, nothing sent
OIKEScan --demo

# decode a captured IKE packet or bare vendor IDs
OIKEScan --hex 4a131c81070358455c5728f20e95452f --format json

# which proposals does an authorised gateway accept?
OIKEScan --target vpn.example.com --probe

# SARIF out
OIKEScan --demo --format sarif --output ike.sarif

# what changed since monday
OIKEScan --target vpn.example.com --probe --output monday.json
OIKEScan --target vpn.example.com --probe --baseline monday.json
```

Run `OIKEScan` with no flags for the interactive menu. `--help` lists every flag.
---

## 🗂️ Project layout

```
main.go      flags, CLI dispatch and the demo
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and txt/md/json/csv/sarif export
ike.go       IKE proposals, fingerprinting, weak-transform detection and grading
packet.go    Ethernet / IPv4 / UDP / ICMP and pcap parsing
net.go       ports, protocols, CIDR math and IP helpers
stats.go     entropy, chi-square, histograms and sparklines
util.go      encoders, hashing, varints and small helpers
mitre.go     ATT&CK reference and tagging
tui.go       interactive menu
help.go      in-app help pages
selftest.go  built-in self-tests
ikeproto.go  IKEv1 / IKEv2 packets: building, reading and the live probe
compare.go   HTML report and the comparison of two reports
html.go      the page frame of the HTML report
```

---

## 🔍 Transparency

OIKEScan is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OIKEScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
