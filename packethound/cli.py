"""Linha de comando: `packethound captura.pcap`."""

import argparse
import sys

from scapy.utils import rdpcap

from packethound import __version__
from packethound.detectors import ALL


def analyze(packets) -> list:
    """Roda todos os detectores e junta os alertas."""
    alerts = []
    for detector in ALL:
        alerts.extend(detector.detect(packets))
    return alerts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="packethound",
        description="Detecta ataques de rede em arquivos .pcap",
    )
    parser.add_argument("pcap", help="arquivo .pcap ou .pcapng para analisar")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        packets = rdpcap(args.pcap)
    except (OSError, ValueError) as exc:  # Scapy usa os dois para arquivo ruim
        print(f"Erro ao ler {args.pcap}: {exc}", file=sys.stderr)
        return 2

    print(f"PacketHound {__version__} - {len(packets)} pacotes lidos de {args.pcap}\n")

    alerts = analyze(packets)
    if not alerts:
        print("Nenhum ataque encontrado.")
        return 0

    for alert in alerts:
        print(alert)
    print(f"\nTotal: {len(alerts)} alerta(s).")
    return 1  # código 1 = achou algo (útil em scripts)


if __name__ == "__main__":
    sys.exit(main())
