"""Detector de ARP spoofing (envenenamento de ARP).

Como o ARP funciona:
    Para mandar um pacote para 192.168.56.1, o computador pergunta na rede:
        "Quem tem 192.168.56.1?"            (ARP request)
    E o dono responde:
        "192.168.56.1 está no MAC 0a:00:..."  (ARP reply)
    O ARP não tem autenticação: QUALQUER UM pode responder, até sem ninguém
    ter perguntado. É isso que ferramentas como `arpspoof` e `ettercap` exploram.

O ataque "homem-no-meio" (MITM):
    O atacante diz à vítima   "o roteador sou eu"
    e diz ao roteador         "a vítima sou eu".
    Agora todo o tráfego entre os dois passa pelo atacante.

O que este detector procura:
    1. Um IP que muda de MAC         -> alguém está se passando por ele
    2. Um MAC que "rouba" 2+ IPs     -> homem-no-meio (gravidade alta)
    3. Respostas que ninguém pediu   -> indício extra (é assim que as ferramentas agem)

Limitação: o primeiro MAC visto para cada IP é tratado como o verdadeiro.
Se a captura começar com a rede JÁ envenenada, os papéis podem se inverter.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from scapy.layers.l2 import ARP

from packethound.models import Alert

NAME = "arpspoof"

REPEAT_THRESHOLD = 3  # quantas vezes o impostor precisa repetir para não ser "só uma troca"

ARP_REQUEST = 1
ARP_REPLY = 2


@dataclass
class _Claim:
    """Um MAC dizendo 'esse IP é meu', quando o IP já tinha outro dono."""
    count: int = 0
    unsolicited: int = 0
    first_seen: float = 0.0
    targets: set = field(default_factory=set)  # para quem ele mentiu


def detect(packets) -> list[Alert]:
    owner = {}                    # IP -> MAC do primeiro dono (o "verdadeiro")
    claims = defaultdict(_Claim)  # (ip, mac_impostor) -> evidências
    asked = set()                 # (quem perguntou, IP perguntado) ainda sem resposta

    for pkt in packets:
        if ARP not in pkt:
            continue
        arp = pkt[ARP]
        ip, mac = arp.psrc, arp.hwsrc.lower()

        # Toda mensagem ARP (pergunta ou resposta) anuncia "IP psrc = MAC hwsrc"
        solicited = True
        if arp.op == ARP_REQUEST:
            asked.add((arp.psrc, arp.pdst))
        elif arp.op == ARP_REPLY:
            solicited = (arp.pdst, arp.psrc) in asked
            asked.discard((arp.pdst, arp.psrc))
        else:
            continue

        if ip in ("0.0.0.0", ""):
            continue  # "ARP probe": a máquina ainda não tem IP

        if ip not in owner:
            owner[ip] = mac
            continue
        if owner[ip] == mac:
            continue

        claim = claims[(ip, mac)]
        if claim.count == 0:
            claim.first_seen = float(pkt.time)
        claim.count += 1
        claim.unsolicited += 0 if solicited else 1
        claim.targets.add(arp.pdst)

    # Quantos IPs cada impostor tentou roubar?
    stolen_by_mac = defaultdict(set)
    for ip, mac in claims:
        stolen_by_mac[mac].add(ip)

    # O IP "de verdade" do impostor (se ele apareceu com o próprio IP)
    real_ip_of = defaultdict(list)
    for ip, mac in owner.items():
        real_ip_of[mac].append(ip)

    alerts = []
    for (ip, mac), claim in claims.items():
        stolen = sorted(stolen_by_mac[mac])
        attacker_ip = ", ".join(real_ip_of.get(mac, [])) or "desconhecido"

        if len(stolen) >= 2:
            severity = "alta"
            others = [s for s in stolen if s != ip]
            message = (f"MAC {mac} se passa por {ip} e também por {', '.join(others)}: "
                       f"homem-no-meio")
        elif claim.count >= REPEAT_THRESHOLD or claim.unsolicited >= REPEAT_THRESHOLD:
            severity = "media"
            message = f"MAC {mac} se passa por {ip} repetidamente ({claim.count}x)"
        else:
            severity = "baixa"
            message = f"{ip} mudou de MAC (pode ser troca de placa de rede ou DHCP)"

        message += f" | MAC original: {owner[ip]}"
        if mac in real_ip_of:
            message += f" | impostor é o {attacker_ip}"

        alerts.append(
            Alert(
                detector=NAME,
                severity=severity,
                src=mac,
                dst=ip,
                message=message,
                details={
                    "ip": ip,
                    "original_mac": owner[ip],
                    "impostor_mac": mac,
                    "impostor_ip": attacker_ip,
                    "claims": claim.count,
                    "unsolicited_replies": claim.unsolicited,
                    "lied_to": sorted(claim.targets),
                    "stolen_ips": stolen,
                    "first_seen": claim.first_seen,
                },
            )
        )

    order = {"alta": 0, "media": 1, "baixa": 2}
    alerts.sort(key=lambda a: (order[a.severity], a.dst))
    return alerts
