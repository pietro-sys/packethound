"""Cria arquivos .pcap de exemplo na pasta samples/.

Uso:  python scripts/make_samples.py
"""

from pathlib import Path

from scapy.utils import wrpcap

from packethound.traffic import (
    arp_mitm,
    arp_normal,
    dns_cdn,
    dns_dga,
    dns_normal,
    dns_tunnel,
    ftp_bruteforce,
    ftp_login,
    http_basic_bruteforce,
    ssh_bruteforce,
    http_basic_login,
    http_form_login,
    http_normal_page,
    normal_browsing,
    syn_scan,
)

OUT = Path(__file__).resolve().parent.parent / "samples"


def main():
    OUT.mkdir(exist_ok=True)
    samples = {
        "portscan.pcap": normal_browsing(connections=50) + syn_scan(ports=range(1, 1025)),
        "normal.pcap": (
            arp_normal() + dns_normal() + dns_cdn()
            + normal_browsing(connections=200) + http_normal_page()
        ),
        "dns.pcap": dns_normal() + dns_tunnel() + dns_dga(),
        "arpspoof.pcap": arp_normal() + arp_mitm(rounds=15),
        "cleartext.pcap": (
            http_normal_page() + ftp_login() + http_basic_login() + http_form_login()
        ),
        "bruteforce.pcap": (
            ssh_bruteforce(attempts=40)
            + http_basic_bruteforce(attempts=20)
            + ftp_bruteforce(
                passwords=["123456", "admin", "root", "toor", "password", "qwerty", "msfadmin"],
                correct="msfadmin",
            )
        ),
    }
    for name, packets in samples.items():
        wrpcap(str(OUT / name), packets)
        print(f"criado samples/{name} ({len(packets)} pacotes)")


if __name__ == "__main__":
    main()
