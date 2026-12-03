"""Cria arquivos .pcap de exemplo na pasta samples/.

Uso:  python scripts/make_samples.py
"""

from pathlib import Path

from scapy.utils import wrpcap

from packethound.traffic import normal_browsing, syn_scan

OUT = Path(__file__).resolve().parent.parent / "samples"


def main():
    OUT.mkdir(exist_ok=True)
    samples = {
        "portscan.pcap": normal_browsing(connections=50) + syn_scan(ports=range(1, 1025)),
        "normal.pcap": normal_browsing(connections=200),
    }
    for name, packets in samples.items():
        wrpcap(str(OUT / name), packets)
        print(f"criado samples/{name} ({len(packets)} pacotes)")


if __name__ == "__main__":
    main()
