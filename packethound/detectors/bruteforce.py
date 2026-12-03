"""Detector de força bruta: muitas tentativas de login em pouco tempo.

Ferramentas como o Hydra testam milhares de senhas, uma atrás da outra.
Na rede isso deixa dois rastros:

1. Respostas de "login falhou" do servidor (quando dá para ler o protocolo):
       FTP  -> "530 Login incorrect."
       HTTP -> "HTTP/1.1 401 Unauthorized"

2. Muitas conexões novas para uma porta de login (serve até para
   protocolos criptografados, como o SSH, onde não dá para ler nada):
       SYN, SYN, SYN, SYN... todos para a porta 22

Contamos isso numa JANELA DE TEMPO (padrão: 60 s). Errar a senha 5 vezes
numa semana é normal; errar 5 vezes em um minuto não é.

Bônus: se depois das falhas vier um "230 Login successful" (FTP), o ataque
DEU CERTO, e o alerta sobe para gravidade alta.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from packethound.models import Alert

NAME = "bruteforce"

WINDOW_SECONDS = 60
FAIL_THRESHOLD = 5         # falhas de login na janela
CONNECTION_THRESHOLD = 15  # conexões novas na janela

# Portas onde muitas conexões seguidas indicam tentativa de login.
# (HTTP fica de fora: navegadores abrem muitas conexões normalmente.)
LOGIN_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
}
HTTP_PORTS = {80, 8080, 8000}


@dataclass
class _Evidence:
    """Tudo que vimos de um atacante contra um serviço."""
    failures: list = field(default_factory=list)     # horários das falhas
    connections: list = field(default_factory=list)  # horários das conexões novas
    success_after_failures: bool = False


def max_in_window(times, window=WINDOW_SECONDS) -> int:
    """Maior número de eventos dentro de qualquer janela de `window` segundos.

    Técnica de "janela deslizante" com dois ponteiros: O(n) depois de ordenar.
    """
    times = sorted(times)
    best = start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _server_reply(pkt):
    """Classifica uma resposta do servidor: 'fail', 'success' ou None."""
    tcp = pkt[TCP]
    payload = bytes(pkt[Raw].load)
    if tcp.sport == 21:
        if payload.startswith(b"530"):
            return "fail"
        if payload.startswith(b"230"):
            return "success"
    elif tcp.sport in HTTP_PORTS and payload.startswith(b"HTTP/1."):
        status = payload.split(b" ", 2)[1:2]
        if status == [b"401"]:
            return "fail"
    return None


def _service(port: int) -> str:
    if port in HTTP_PORTS:
        return "HTTP"
    return LOGIN_PORTS.get(port, f"porta {port}")


def detect(packets) -> list[Alert]:
    # (atacante, servidor, porta) -> evidências
    evidence: dict[tuple[str, str, int], _Evidence] = defaultdict(_Evidence)

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        ip, tcp = pkt[IP], pkt[TCP]
        when = float(pkt.time)

        # Rastro 2: conexão nova (SYN sem ACK) para porta de login
        if "S" in tcp.flags and "A" not in tcp.flags and tcp.dport in LOGIN_PORTS:
            evidence[(ip.src, ip.dst, tcp.dport)].connections.append(when)
            continue

        # Rastro 1: resposta do servidor (vai do servidor para o atacante)
        if Raw not in pkt:
            continue
        reply = _server_reply(pkt)
        if reply is None:
            continue
        ev = evidence[(ip.dst, ip.src, tcp.sport)]
        if reply == "fail":
            ev.failures.append(when)
        elif ev.failures:  # sucesso depois de falhas
            ev.success_after_failures = True

    alerts = []
    for (attacker, server, port), ev in evidence.items():
        failures = max_in_window(ev.failures)
        connections = max_in_window(ev.connections)
        if failures < FAIL_THRESHOLD and connections < CONNECTION_THRESHOLD:
            continue

        service = _service(port)
        if failures >= FAIL_THRESHOLD:
            message = f"{service}: {failures} logins falharam em {WINDOW_SECONDS}s"
        else:
            message = f"{service}: {connections} conexões em {WINDOW_SECONDS}s"
        if ev.success_after_failures:
            message += " e depois o login DEU CERTO"

        alerts.append(
            Alert(
                detector=NAME,
                severity="alta" if ev.success_after_failures else "media",
                src=attacker,
                dst=server,
                message=message,
                details={
                    "service": service,
                    "port": port,
                    "failures_in_window": failures,
                    "connections_in_window": connections,
                    "total_failures": len(ev.failures),
                    "compromised": ev.success_after_failures,
                },
            )
        )

    alerts.sort(key=lambda a: (a.severity != "alta", -a.details["failures_in_window"]))
    return alerts
