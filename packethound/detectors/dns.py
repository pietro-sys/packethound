"""Detector de DNS suspeito: túnel DNS (exfiltração) e DGA (malware).

Por que o DNS?
    Quase toda rede deixa o DNS passar, mesmo as mais fechadas. Por isso
    atacantes usam o DNS como "canal escondido".

1. TÚNEL DNS (ex.: iodine, dnscat2)
   Os dados roubados são codificados DENTRO do nome consultado:
       mzxw6ytboi3dmnzqgezdgnbv.t.exfil.example
       on2hezlbmrsxe4tfmnzgk3tj.t.exfil.example
       ...
   Sinais: MUITOS subdomínios diferentes sob o MESMO domínio, e esses
   subdomínios são longos e "aleatórios" (entropia alta).

2. DGA - Domain Generation Algorithm (malware procurando o servidor de comando)
   O malware gera centenas de nomes aleatórios por dia (xkqjzpwm.com,
   bqvtrhlz.net...) e tenta todos até achar um que o criminoso registrou.
   Sinal: um computador recebendo MUITOS "esse domínio não existe" (NXDOMAIN)
   em pouco tempo.

Limitação: o "domínio base" é sempre os 2 últimos rótulos (exfil.example).
Domínios como "algo.com.br" ficam agrupados como "com.br".
"""

from collections import defaultdict
from dataclasses import dataclass, field

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP

from packethound.models import Alert
from packethound.utils import max_in_window, shannon_entropy

NAME = "dns"

# Túnel
TUNNEL_MIN_SUBDOMAINS = 20  # subdomínios diferentes sob o mesmo domínio
ENTROPY_THRESHOLD = 3.5     # entropia média (bits por caractere)
LONG_SUBDOMAIN = 30         # tamanho médio, em caracteres
DATA_LABEL_MIN = 8          # rótulo com 8+ caracteres = provavelmente dado codificado

# DGA
WINDOW_SECONDS = 60
NXDOMAIN_THRESHOLD = 10     # domínios diferentes inexistentes na janela

NXDOMAIN = 3                # código de resposta DNS "não existe"
QTYPE_NAMES = {1: "A", 16: "TXT", 28: "AAAA", 10: "NULL", 5: "CNAME", 15: "MX"}


def split_name(name: str) -> tuple[str, str]:
    """'abc.t.exfil.example' -> ('abc.t', 'exfil.example')"""
    labels = name.rstrip(".").lower().split(".")
    if len(labels) <= 2:
        return "", ".".join(labels)
    return ".".join(labels[:-2]), ".".join(labels[-2:])


@dataclass
class _DomainStats:
    subdomains: set = field(default_factory=set)
    qtypes: dict = field(default_factory=lambda: defaultdict(int))


def _tunnel_alerts(stats_by_pair) -> list[Alert]:
    alerts = []
    for (client, base), stats in stats_by_pair.items():
        subs = stats.subdomains
        if len(subs) < TUNNEL_MIN_SUBDOMAINS:
            continue
        # A entropia é medida sem os pontos (só o "conteúdo")
        avg_entropy = sum(shannon_entropy(s.replace(".", "")) for s in subs) / len(subs)
        avg_length = sum(len(s) for s in subs) / len(subs)
        if avg_entropy < ENTROPY_THRESHOLD and avg_length < LONG_SUBDOMAIN:
            continue  # muitos nomes, mas "comportados" (ex.: img1, img2... de um CDN)

        # Estimativa do que vazou: só os rótulos longos carregam dados
        # (os curtos são contadores de sequência, prefixos fixos etc.)
        payload_bytes = sum(len(label) for s in subs for label in s.split(".")
                            if len(label) >= DATA_LABEL_MIN)
        top_qtype = max(stats.qtypes, key=stats.qtypes.get)
        alerts.append(
            Alert(
                detector=NAME,
                severity="alta",
                src=client,
                dst=base,
                message=(
                    f"possível túnel DNS: {len(subs)} subdomínios únicos de *.{base} "
                    f"(entropia média {avg_entropy:.1f}, ~{payload_bytes / 1024:.1f} KB de dados codificados nos nomes)"
                ),
                details={
                    "kind": "tunnel",
                    "base_domain": base,
                    "unique_subdomains": len(subs),
                    "avg_entropy": round(avg_entropy, 2),
                    "avg_length": round(avg_length, 1),
                    "encoded_bytes": payload_bytes,
                    "main_qtype": QTYPE_NAMES.get(top_qtype, str(top_qtype)),
                    "examples": sorted(subs)[:3],
                },
            )
        )
    return alerts


def _dga_alerts(nx_by_client) -> list[Alert]:
    alerts = []
    for client, events in nx_by_client.items():
        # Só conta a PRIMEIRA vez de cada nome (repetir o mesmo erro não é DGA)
        first_time = {}
        for when, name in events:
            first_time.setdefault(name, when)
        in_window = max_in_window(first_time.values(), WINDOW_SECONDS)
        if in_window < NXDOMAIN_THRESHOLD:
            continue
        alerts.append(
            Alert(
                detector=NAME,
                severity="alta",
                src=client,
                dst="servidor DNS",
                message=(
                    f"possível malware (DGA): {in_window} domínios inexistentes "
                    f"consultados em {WINDOW_SECONDS}s"
                ),
                details={
                    "kind": "dga",
                    "nxdomains_in_window": in_window,
                    "unique_nxdomains": len(first_time),
                    "examples": sorted(first_time)[:5],
                },
            )
        )
    return alerts


def detect(packets) -> list[Alert]:
    stats_by_pair = defaultdict(_DomainStats)  # (cliente, domínio base) -> estatísticas
    nx_by_client = defaultdict(list)           # cliente -> [(horário, nome inexistente)]

    for pkt in packets:
        if IP not in pkt or DNS not in pkt or DNSQR not in pkt:
            continue
        dns = pkt[DNS]
        question = pkt[DNSQR]
        name = question.qname.decode("latin-1", errors="replace").rstrip(".").lower()

        if dns.qr == 0:  # pergunta (cliente -> servidor)
            sub, base = split_name(name)
            if sub:
                stats = stats_by_pair[(pkt[IP].src, base)]
                stats.subdomains.add(sub)
                stats.qtypes[question.qtype] += 1
        elif dns.rcode == NXDOMAIN:  # resposta "não existe" (servidor -> cliente)
            nx_by_client[pkt[IP].dst].append((float(pkt.time), name))

    return _tunnel_alerts(stats_by_pair) + _dga_alerts(nx_by_client)
