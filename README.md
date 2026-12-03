# 🐕 PacketHound

🇺🇸 English | [🇧🇷 Português](README.pt-BR.md)

**A network attack detector for `.pcap` files, written in Python with Scapy.**

Give it a traffic capture (from Wireshark, tcpdump...) and PacketHound points out
what looks like an attack, the way a SOC analyst would.

```
$ packethound samples/portscan.pcap
PacketHound 0.1.0 - 2202 pacotes lidos de samples/portscan.pcap

[ALTA] portscan: 192.168.56.101 -> 192.168.56.102 | SYN enviado para 1024 portas diferentes

Total: 1 alerta(s).
```

> **Note:** the tool's output is in Portuguese for now. Severities: `ALTA` = high,
> `MEDIA` = medium, `BAIXA` = low.

## Detectors

| Detector | What it looks for | Status |
|---|---|---|
| `portscan` | Port scans (e.g. `nmap -sS`) | ✅ done |
| `cleartext` | Cleartext passwords (FTP, HTTP Basic, HTTP forms) | ✅ done |
| `bruteforce` | Many login attempts in a short time (FTP, HTTP, SSH...) | ✅ done |
| `arpspoof` | ARP spoofing and man-in-the-middle (MITM) attacks | ✅ done |
| `dns` | DNS tunneling (data exfiltration) and DGA (malware) | ✅ done |

## How the port scan detector works

In a SYN scan, the attacker sends a packet with only the **SYN** flag set
("I want to open a connection") to **many different ports** on the same target.
A normal user opens connections to just a few ports (80, 443...).

For each *(source, destination)* pair, the detector counts how many
**different** ports received a SYN without ACK. More than 20 → alert.
Severity goes up with the number of ports (20+ low, 100+ medium, 500+ high).

> Equivalent Wireshark filter: `tcp.flags.syn == 1 && tcp.flags.ack == 0`

## How the cleartext password detector works

Unencrypted protocols send usernames and passwords "in the open" over the network:

| Protocol | How the password shows up |
|---|---|
| FTP | `USER msfadmin` and `PASS msfadmin` commands |
| HTTP Basic | `Authorization: Basic YWRtaW46...`, which is just base64 (not encryption) |
| HTTP form | POST body: `username=admin&password=...` |

```
[ALTA] cleartext: 192.168.56.101 -> 192.168.56.102 | FTP: login de 'msfadmin' com senha em texto puro (m*******)
[ALTA] cleartext: 192.168.56.1 -> 192.168.56.102 | HTTP Basic: login de 'admin' com senha em texto puro (a*******)
[ALTA] cleartext: 192.168.56.1 -> 192.168.56.102 | HTTP form: login de 'admin' com senha em texto puro (p*******)
```

**Passwords are masked in alerts.** A security tool shouldn't become a password
leaker, and there's a test to make sure of it.

The detector only reports passwords that **the server accepted** (FTP `230`, HTTP other than `401`).
In a brute-force attack with 1,000 wrong passwords, you get 1 alert with the password that worked,
not 1,000 alerts of noise.

**Known limitation:** each packet is analyzed on its own, without reassembling the TCP stream.
A login split across several packets may go unnoticed.

> Equivalent Wireshark filter: `ftp.request.command == "PASS" || http.authorization || http.request.method == "POST"`

## How the brute-force detector works

Tools like Hydra try thousands of passwords in a row. That leaves two traces on the network:

1. **Failure replies from the server**, when the protocol is readable:
   FTP `530 Login incorrect`, HTTP `401 Unauthorized`
2. **Many new connections to a login port**. This works even with
   **encrypted** protocols like SSH, where nothing can be read.

Everything is counted in a **60-second sliding window**: getting your password wrong
5 times in a week is normal, but 5 times in one minute is not.

```
[ALTA] bruteforce: 192.168.56.101 -> 192.168.56.102 | FTP: 6 logins falharam em 60s e depois o login DEU CERTO
[MEDIA] bruteforce: 192.168.56.101 -> 192.168.56.102 | HTTP: 20 logins falharam em 60s
[MEDIA] bruteforce: 192.168.56.101 -> 192.168.56.102 | SSH: 40 conexões em 60s
```

If an accepted login comes after the failures, **the attack succeeded** and severity goes up to high.

| Threshold | Default value |
|---|---|
| Time window | 60 s |
| Failed logins in the window | 5 |
| New connections in the window (login ports) | 15 |

> Equivalent Wireshark filter: `ftp.response.code == 530 || http.response.code == 401`

## How the ARP spoofing detector works

ARP maps IP addresses to MAC addresses ("192.168.56.1 is at MAC 0a:00:...").
It has **no authentication**: any machine can answer, even when nobody asked.
In a **man-in-the-middle** attack, the attacker tells the victim "I'm the router"
and tells the router "I'm the victim". From then on, all their traffic goes through the attacker.

The detector remembers the first MAC seen for each IP and looks for:

| Situation | Severity |
|---|---|
| One MAC impersonating **2 or more IPs** (man-in-the-middle) | high |
| One MAC impersonating an IP **repeatedly** | medium |
| An IP that changed MAC **once** (new network card, DHCP) | low |

```
[ALTA] arpspoof: 08:00:27:aa:aa:aa -> 192.168.56.1 | MAC 08:00:27:aa:aa:aa se passa por 192.168.56.1 e também por 192.168.56.102: homem-no-meio | MAC original: 0a:00:27:00:00:01 | impostor é o 192.168.56.101
```

The alert also counts **replies nobody asked for** (that's how `arpspoof` and
`ettercap` work), shows **who the attacker lied to** and reveals the **impostor's real IP**.

**Known limitation:** if the capture starts with the network already poisoned, the first
MAC seen may be the attacker's, and the roles get swapped.

> Equivalent Wireshark filter: `arp.duplicate-address-detected || arp.opcode == 2`

## How the suspicious DNS detector works

Almost every network lets DNS through, even the most locked-down ones. That's why attackers
use it as a hidden channel. The detector looks for two behaviors:

**1. DNS tunneling (exfiltration, e.g. iodine, dnscat2).** Stolen data goes *inside* the queried name:

```
mzxw6ytboi3dmnzqgezdgnbvgy3tqojq.0.t.exfil.example
on2hezlbmrsxe4tfmnzgk3tjmfzxi5dv.1.t.exfil.example
...
```

The signal is **many different subdomains** under the same domain that are **long** or have
**high entropy**. [Shannon entropy](packethound/utils.py) measures how "random" a piece of
text is: `google` scores ~1.9 bits per character, while base32 data goes above 4.
The alert also estimates **how much data was leaked**.

**2. DGA (Domain Generation Algorithm).** Malware generates hundreds of random domains
(`xkqjzpwm.com`, `bqvtrhlz.net`...) until it finds the criminal's server. Almost none of them
exist, so the signal is **many NXDOMAIN replies** ("does not exist") in a short time.

```
[ALTA] dns: 192.168.56.102 -> exfil.example | possível túnel DNS: 68 subdomínios únicos de *.exfil.example (entropia média 4.3, ~2.0 KB de dados codificados nos nomes)
[ALTA] dns: 192.168.56.102 -> servidor DNS | possível malware (DGA): 30 domínios inexistentes consultados em 60s
```

Cases that do **not** raise an alert, each with its own test: normal browsing, a typo,
a CDN with `img1`, `img2`, `img3`... (many names, but simple ones) and a misconfigured
program repeating the same nonexistent domain.

**Known limitation:** the base domain is always the last 2 labels, so
`site.com.br` is grouped as `com.br`.

> Equivalent Wireshark filter: `dns.flags.rcode == 3 || len(dns.qry.name) > 50`

## Installation

```bash
git clone https://github.com/pietro-sys/packethound.git
cd packethound
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
packethound capture.pcap
```

Exit codes: `0` = nothing found, `1` = alerts found, `2` = error reading the file.
This makes it easy to use the tool in scripts and pipelines.

## Test traffic without a lab

The [`packethound/traffic.py`](packethound/traffic.py) module **generates fake traffic**
with Scapy (nothing is sent to the network). That's how the tests work,
and also how the files in `samples/` were created:

```bash
python scripts/make_samples.py
```

The generated `.pcap` files open normally in Wireshark.

## Tests

```bash
pytest
```

## Project structure

```
packethound/
├── cli.py            # command line
├── models.py         # Alert class
├── traffic.py        # fake traffic generator (Scapy)
├── utils.py          # sliding window and Shannon entropy
└── detectors/
    ├── __init__.py   # list of active detectors
    ├── portscan.py   # port scan detector
    ├── cleartext.py  # cleartext password detector
    ├── bruteforce.py # brute-force detector
    ├── arpspoof.py   # ARP spoofing / man-in-the-middle detector
    └── dns.py        # DNS tunneling and DGA detector
tests/                # pytest tests
samples/              # sample captures
```

## Disclaimer

Educational project. The sample captures are synthetic, and the hands-on tests
were done in an isolated lab (Kali + Metasploitable 2 on a host-only network).
Only analyze traffic from networks you are authorized to monitor.

## License

[MIT](LICENSE)
