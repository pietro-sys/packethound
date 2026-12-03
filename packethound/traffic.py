"""Gera tráfego de rede FALSO com o Scapy, para testes e demonstrações.

Nada aqui é enviado para a rede: os pacotes só existem na memória
(ou num arquivo .pcap, se você salvar).
"""

import base64
import random

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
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


# --- Força bruta (com horários controlados) --------------------------------

def _at(packets, when):
    """Define o horário (timestamp) de todos os pacotes."""
    for p in packets:
        p.time = when
    return packets


def _handshake(client, server, sport, dport):
    return [
        _pkt(client, server, sport=sport, dport=dport, flags="S"),
        _pkt(server, client, sport=dport, dport=sport, flags="SA"),
        _pkt(client, server, sport=sport, dport=dport, flags="A"),
    ]


def ftp_bruteforce(client=ATTACKER, server=TARGET, user="msfadmin",
                   passwords=None, correct=None, start=1_700_000_000.0, interval=0.5):
    """Imita o Hydra no FTP: uma conexão nova por senha testada.

    `correct`: se uma das senhas for a certa, o servidor responde 230 nela.
    `interval`: segundos entre uma tentativa e outra.
    """
    if passwords is None:
        passwords = [f"senha{i}" for i in range(30)]
    packets = []
    for i, password in enumerate(passwords):
        sport = 46000 + i
        ok = password == correct
        attempt = _handshake(client, server, sport, 21) + _conversation(client, server, sport, 21, [
            (False, b"220 (vsFTPd 2.3.4)\r\n"),
            (True, f"USER {user}\r\n".encode()),
            (False, b"331 Please specify the password.\r\n"),
            (True, f"PASS {password}\r\n".encode()),
            (False, b"230 Login successful.\r\n" if ok else b"530 Login incorrect.\r\n"),
        ])
        packets += _at(attempt, start + i * interval)
        if ok:
            break  # o Hydra para quando acha a senha
    return packets


def ssh_bruteforce(client=ATTACKER, server=TARGET, attempts=40,
                   start=1_700_000_000.0, interval=1.0):
    """SSH é criptografado: só dá para ver MUITAS conexões para a porta 22."""
    packets = []
    for i in range(attempts):
        sport = 47000 + i
        attempt = _handshake(client, server, sport, 22) + _conversation(client, server, sport, 22, [
            (False, b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n"),
            (True, b"SSH-2.0-libssh_0.10\r\n"),
            (True, bytes(range(64))),  # "lixo" criptografado
        ])
        packets += _at(attempt, start + i * interval)
    return packets


def http_basic_bruteforce(client=ATTACKER, server=TARGET, attempts=20,
                          start=1_700_000_000.0, interval=0.2):
    """Várias tentativas de HTTP Basic, todas respondidas com 401."""
    packets = []
    for i in range(attempts):
        token = base64.b64encode(f"admin:tentativa{i}".encode()).decode()
        attempt = _conversation(client, server, 48000 + i, 80, [
            (True, f"GET /admin/ HTTP/1.1\r\nHost: {server}\r\nAuthorization: Basic {token}\r\n\r\n".encode()),
            (False, b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n"),
        ])
        packets += _at(attempt, start + i * interval)
    return packets


# --- ARP -------------------------------------------------------------------

GATEWAY = CLIENT  # no laboratório host-only, o .1 é o "roteador"
BROADCAST = "ff:ff:ff:ff:ff:ff"


def _arp(op, sender_mac, sender_ip, target_mac, target_ip, eth_dst=None):
    eth = Ether(src=sender_mac, dst=eth_dst or target_mac)
    return eth / ARP(op=op, hwsrc=sender_mac, psrc=sender_ip, hwdst=target_mac, pdst=target_ip)


def arp_normal(hosts=(GATEWAY, TARGET, ATTACKER), start=1_700_000_000.0):
    """ARP normal: cada máquina pergunta pelas outras e o dono certo responde."""
    packets = []
    t = start
    for asker in hosts:
        for asked in hosts:
            if asker == asked:
                continue
            request = _arp(1, MACS[asker], asker, "00:00:00:00:00:00", asked, eth_dst=BROADCAST)
            reply = _arp(2, MACS[asked], asked, MACS[asker], asker)
            packets += _at([request], t) + _at([reply], t + 0.001)
            t += 1
    return packets


def arp_mitm(attacker=ATTACKER, victim=TARGET, gateway=GATEWAY, rounds=10,
             start=1_700_000_100.0, interval=2.0):
    """Imita o `arpspoof`: a cada 2 s, sem ninguém perguntar, o atacante diz
    à vítima "eu sou o roteador" e ao roteador "eu sou a vítima"."""
    mac = MACS[attacker]
    packets = []
    for i in range(rounds):
        t = start + i * interval
        to_victim = _arp(2, mac, gateway, MACS[victim], victim)
        to_gateway = _arp(2, mac, victim, MACS[gateway], gateway)
        packets += _at([to_victim, to_gateway], t)
    return packets


def arp_nic_change(ip=TARGET, new_mac="08:00:27:cc:cc:cc", start=1_700_000_200.0):
    """Uma máquina trocou de placa de rede e se anunciou UMA vez (ARP gratuito)."""
    announce = _arp(2, new_mac, ip, BROADCAST, ip, eth_dst=BROADCAST)
    return _at([announce], start)


# --- DNS -------------------------------------------------------------------

DNS_SERVER = GATEWAY


def _dns_exchange(client, name, qtype="A", answer="93.184.216.34", nxdomain=False,
                  when=1_700_000_000.0, qid=1, server=DNS_SERVER):
    """Uma pergunta DNS e a resposta do servidor."""
    sport = 30000 + qid % 30000
    question = DNSQR(qname=name, qtype=qtype)
    query = (Ether(src=MACS.get(client, "02:00:00:00:00:01"), dst=MACS.get(server, "02:00:00:00:00:02"))
             / IP(src=client, dst=server) / UDP(sport=sport, dport=53)
             / DNS(id=qid, rd=1, qd=question))
    if nxdomain:
        dns_reply = DNS(id=qid, qr=1, rcode=3, qd=question)
    elif qtype == "TXT":
        dns_reply = DNS(id=qid, qr=1, qd=question, an=DNSRR(rrname=name, type="TXT", rdata="ok"))
    else:
        dns_reply = DNS(id=qid, qr=1, qd=question, an=DNSRR(rrname=name, type="A", rdata=answer))
    reply = (Ether(src=MACS.get(server, "02:00:00:00:00:02"), dst=MACS.get(client, "02:00:00:00:00:01"))
             / IP(src=server, dst=client) / UDP(sport=53, dport=sport) / dns_reply)
    return _at([query], when) + _at([reply], when + 0.01)


def dns_normal(client=CLIENT, start=1_700_000_000.0):
    """Navegação comum: poucos domínios, repetidos, nomes "legíveis"."""
    names = ["www.google.com", "github.com", "www.linkedin.com", "pypi.org",
             "files.pythonhosted.org", "www.wireshark.org", "docs.python.org"]
    packets = []
    for i in range(60):
        packets += _dns_exchange(client, names[i % len(names)], when=start + i * 5, qid=i)
    # um erro de digitação de vez em quando também é normal
    packets += _dns_exchange(client, "www.gogle.cmo", nxdomain=True, when=start + 400, qid=999)
    return packets


def dns_cdn(client=CLIENT, count=40, start=1_700_000_000.0):
    """Um site que carrega imagens de img1, img2, img3... (muitos nomes, mas "comportados")."""
    return [p for i in range(count)
            for p in _dns_exchange(client, f"img{i}.cdn.example", when=start + i * 0.1, qid=2000 + i)]


def dns_tunnel(client=TARGET, domain="t.exfil.example", data=None, chunk=30,
               qtype="TXT", start=1_700_000_000.0, interval=0.2):
    """Imita um túnel DNS: dados codificados em base32 dentro dos subdomínios.

    Ex.: "mzxw6ytboi3dmnzq...".t.exfil.example
    """
    if data is None:
        data = ("usuario;senha;cartao\n" * 60).encode()  # "arquivo roubado" de mentira
    encoded = base64.b32encode(data).decode().rstrip("=").lower()
    chunks = [encoded[i:i + chunk] for i in range(0, len(encoded), chunk)]
    packets = []
    for seq, piece in enumerate(chunks):
        name = f"{piece}.{seq}.{domain}"
        packets += _dns_exchange(client, name, qtype=qtype, when=start + seq * interval, qid=3000 + seq)
    return packets


def dns_dga(client=TARGET, count=30, start=1_700_000_000.0, interval=1.0, seed=7):
    """Imita malware com DGA: nomes aleatórios, quase todos inexistentes (NXDOMAIN)."""
    rng = random.Random(seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    packets = []
    for i in range(count):
        name = "".join(rng.choice(letters) for _ in range(rng.randint(10, 16)))
        name += rng.choice([".com", ".net", ".org", ".info"])
        packets += _dns_exchange(client, name, nxdomain=True, when=start + i * interval, qid=4000 + i)
    return packets
