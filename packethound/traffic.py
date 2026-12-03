"""Gera tráfego de rede FALSO com o Scapy, para testes e demonstrações.

Nada aqui é enviado para a rede: os pacotes só existem na memória
(ou num arquivo .pcap, se você salvar).
"""

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

ATTACKER = "192.168.56.101"  # Kali
TARGET = "192.168.56.102"    # Metasploitable 2
CLIENT = "192.168.56.1"      # máquina "normal"

# MACs fixos: sem eles o Scapy tenta descobrir o MAC na rede real (lento!)
MACS = {
    ATTACKER: "08:00:27:aa:aa:aa",
    TARGET: "08:00:27:bb:bb:bb",
    CLIENT: "0a:00:27:00:00:01",
}


def _pkt(src, dst, **tcp):
    """Monta Ether/IP/TCP com MACs fixos."""
    eth = Ether(src=MACS.get(src, "02:00:00:00:00:01"), dst=MACS.get(dst, "02:00:00:00:00:02"))
    return eth / IP(src=src, dst=dst) / TCP(**tcp)


def syn_scan(src=ATTACKER, dst=TARGET, ports=range(1, 1025), open_ports=(21, 22, 23, 80)):
    """Imita um `nmap -sS`: SYN para cada porta, e o alvo responde.

    Porta aberta  -> alvo responde SYN-ACK, atacante manda RST.
    Porta fechada -> alvo responde RST-ACK.
    """
    packets = []
    for i, port in enumerate(ports):
        sport = 40000 + (i % 20000)
        packets.append(_pkt(src, dst, sport=sport, dport=port, flags="S"))
        if port in open_ports:
            packets.append(_pkt(dst, src, sport=port, dport=sport, flags="SA"))
            packets.append(_pkt(src, dst, sport=sport, dport=port, flags="R"))
        else:
            packets.append(_pkt(dst, src, sport=port, dport=sport, flags="RA"))
    return packets


def normal_browsing(src=CLIENT, dst=TARGET, ports=(80, 443), connections=30):
    """Imita alguém usando o site normalmente: várias conexões, poucas portas."""
    packets = []
    for i in range(connections):
        port = ports[i % len(ports)]
        sport = 50000 + i
        packets += [
            _pkt(src, dst, sport=sport, dport=port, flags="S"),
            _pkt(dst, src, sport=port, dport=sport, flags="SA"),
            _pkt(src, dst, sport=sport, dport=port, flags="A"),
        ]
    return packets
