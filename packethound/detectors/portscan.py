"""Detector de varredura de portas (port scan), como o `nmap -sS`.

A ideia:
    Numa varredura, o atacante manda um pacote TCP com só a flag SYN
    ("quero abrir uma conexão") para MUITAS portas diferentes do mesmo alvo.
    Tráfego normal abre conexões para poucas portas (80, 443, 22...).

    Então contamos: para cada par (atacante, alvo), quantas portas
    DIFERENTES receberam um SYN sem ACK. Passou do limite -> alerta.
"""

from collections import defaultdict

from scapy.layers.inet import IP, TCP

from packethound.models import Alert

NAME = "portscan"
DEFAULT_THRESHOLD = 20  # quantas portas diferentes contam como varredura


def _is_syn_only(tcp: TCP) -> bool:
    """True se o pacote tem a flag SYN e NÃO tem ACK (início de conexão)."""
    flags = tcp.flags
    return "S" in flags and "A" not in flags


def _severity(port_count: int) -> str:
    if port_count >= 500:
        return "alta"
    if port_count >= 100:
        return "media"
    return "baixa"


def detect(packets, threshold: int = DEFAULT_THRESHOLD) -> list[Alert]:
    """Procura varreduras de portas numa lista de pacotes do Scapy."""
    # (ip_origem, ip_destino) -> conjunto de portas que receberam SYN
    ports_by_pair: dict[tuple[str, str], set[int]] = defaultdict(set)

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        if not _is_syn_only(pkt[TCP]):
            continue
        ports_by_pair[(pkt[IP].src, pkt[IP].dst)].add(pkt[TCP].dport)

    alerts = []
    for (src, dst), ports in ports_by_pair.items():
        if len(ports) < threshold:
            continue
        alerts.append(
            Alert(
                detector=NAME,
                severity=_severity(len(ports)),
                src=src,
                dst=dst,
                message=f"SYN enviado para {len(ports)} portas diferentes",
                details={"port_count": len(ports), "ports": sorted(ports)},
            )
        )

    # Os maiores primeiro
    alerts.sort(key=lambda a: a.details["port_count"], reverse=True)
    return alerts
