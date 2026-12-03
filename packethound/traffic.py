"""Gera tráfego de rede FALSO com o Scapy, para testes e demonstrações.

Nada aqui é enviado para a rede: os pacotes só existem na memória
(ou num arquivo .pcap, se você salvar).
"""

import base64

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

ATTACKER = "192.168.56.101"  # Kali
TARGET = "192.168.56.102"    # Metasploitable 2
CLIENT = "192.168.56.1"      # máquina "normal"

# MACs fixos: sem eles o Scapy tenta descobrir o MAC na rede real (lento!)
MACS = {
    ATTACKER: "08:00:27:aa:aa:aa",
    TARGET: "08:00:27:bb:bb:bb",
    CLIENT: "0a:00:27:00:00:01",
}


def _pkt(src, dst, load=None, **tcp):
    """Monta Ether/IP/TCP com MACs fixos. `load` = dados da aplicação (bytes)."""
    eth = Ether(src=MACS.get(src, "02:00:00:00:00:01"), dst=MACS.get(dst, "02:00:00:00:00:02"))
    pkt = eth / IP(src=src, dst=dst) / TCP(**tcp)
    if load is not None:
        pkt = pkt / Raw(load=load)
    return pkt


def _conversation(client, server, sport, dport, messages):
    """Uma conversa TCP: messages = [(True, b"do cliente"), (False, b"do servidor"), ...]"""
    packets = []
    for from_client, data in messages:
        if from_client:
            packets.append(_pkt(client, server, data, sport=sport, dport=dport, flags="PA"))
        else:
            packets.append(_pkt(server, client, data, sport=dport, dport=sport, flags="PA"))
    return packets


def ftp_login(client=ATTACKER, server=TARGET, user="msfadmin", password="msfadmin", sport=41000):
    """Login FTP: USER e PASS vão abertos na rede."""
    return _conversation(client, server, sport, 21, [
        (False, b"220 (vsFTPd 2.3.4)\r\n"),
        (True, f"USER {user}\r\n".encode()),
        (False, b"331 Please specify the password.\r\n"),
        (True, f"PASS {password}\r\n".encode()),
        (False, b"230 Login successful.\r\n"),
    ])


def http_basic_login(client=CLIENT, server=TARGET, user="admin", password="admin123", sport=42000):
    """HTTP Basic Auth: 'usuario:senha' só em base64 (não é criptografia!)."""
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = (
        "GET /phpmyadmin/ HTTP/1.1\r\n"
        f"Host: {server}\r\n"
        f"Authorization: Basic {token}\r\n\r\n"
    )
    return _conversation(client, server, sport, 80, [
        (True, request.encode()),
        (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ])


def http_form_login(client=CLIENT, server=TARGET, user="admin", password="password", sport=43000):
    """Formulário de login enviado por HTTP (sem HTTPS), como o do DVWA."""
    body = f"username={user}&password={password}&Login=Login"
    request = (
        "POST /dvwa/login.php HTTP/1.1\r\n"
        f"Host: {server}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
        f"{body}"
    )
    return _conversation(client, server, sport, 80, [
        (True, request.encode()),
        (False, b"HTTP/1.1 302 Found\r\nLocation: index.php\r\n\r\n"),
    ])


def http_normal_page(client=CLIENT, server=TARGET, sport=44000):
    """Uma página HTTP comum, sem login."""
    return _conversation(client, server, sport, 80, [
        (True, f"GET /index.html HTTP/1.1\r\nHost: {server}\r\n\r\n".encode()),
        (False, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
    ])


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
