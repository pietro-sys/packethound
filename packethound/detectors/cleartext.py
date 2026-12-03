"""Detector de senhas trafegando em texto puro (sem criptografia).

Protocolos antigos mandam usuário e senha "abertos" na rede. Qualquer
um que capture o tráfego (como nós, com o Wireshark) consegue ler.

O que este detector procura:
    FTP         -> comandos "USER fulano" e "PASS segredo" (porta 21)
    HTTP Basic  -> cabeçalho "Authorization: Basic <base64 de usuario:senha>"
    HTTP form   -> POST com campos tipo "password=", "senha=", "pwd="

As senhas NUNCA aparecem inteiras no alerta: são mascaradas (ex.: "s*****").
Um detector de segurança não deve virar um vazador de senhas.

Limitação: cada pacote é analisado sozinho (sem remontar o fluxo TCP).
Se o login vier quebrado em vários pacotes, pode passar despercebido.
"""

import base64
import binascii
from urllib.parse import parse_qs

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from packethound.models import Alert

NAME = "cleartext"

FTP_PORT = 21
# Tuplas (e não sets) porque a ORDEM importa: é a prioridade.
# Ex.: no DVWA o botão de enviar se chama "Login", então "username" tem que vir antes.
PASSWORD_FIELDS = ("password", "passwd", "senha", "pass", "pwd")
USER_FIELDS = ("username", "usuario", "user", "email", "login")


def mask(secret: str) -> str:
    """'segredo' -> 's******'. Mostra só a 1ª letra e o tamanho."""
    if not secret:
        return ""
    return secret[0] + "*" * (len(secret) - 1)


def _alert(protocol, src, dst, user, password, port) -> Alert:
    return Alert(
        detector=NAME,
        severity="alta",
        src=src,
        dst=dst,
        message=f"{protocol}: login de '{user}' com senha em texto puro ({mask(password)})",
        details={"protocol": protocol, "user": user, "password_masked": mask(password), "port": port},
    )


# --- FTP ------------------------------------------------------------------

def _ftp_command(payload: bytes):
    """b'USER admin\\r\\n' -> ('USER', 'admin'). Retorna None se não for USER/PASS."""
    line = payload.decode("latin-1").strip()
    command, _, arg = line.partition(" ")
    if command.upper() in ("USER", "PASS"):
        return command.upper(), arg
    return None


# --- HTTP -----------------------------------------------------------------

def _http_basic(text: str):
    """Procura 'Authorization: Basic ...' e devolve (usuario, senha)."""
    for line in text.split("\r\n"):
        name, _, value = line.partition(":")
        if name.strip().lower() != "authorization":
            continue
        scheme, _, token = value.strip().partition(" ")
        if scheme.lower() != "basic":
            continue
        try:
            decoded = base64.b64decode(token.strip(), validate=True).decode("latin-1")
        except (binascii.Error, ValueError):
            return None
        user, sep, password = decoded.partition(":")
        if sep:
            return user, password
    return None


def _http_form(text: str):
    """Procura um POST de formulário com campo de senha. Devolve (usuario, senha)."""
    if not text.startswith("POST "):
        return None
    _, sep, body = text.partition("\r\n\r\n")
    if not sep or not body:
        return None
    fields = {k.lower(): v[0] for k, v in parse_qs(body).items()}
    password = next((fields[f] for f in PASSWORD_FIELDS if f in fields), None)
    if password is None:
        return None
    user = next((fields[f] for f in USER_FIELDS if f in fields), "?")
    return user, password


# --- Detector -------------------------------------------------------------

def detect(packets) -> list[Alert]:
    alerts = []
    seen = set()  # evita repetir o mesmo login (retransmissões)
    ftp_users = {}  # (cliente, servidor, porta_cliente) -> usuário do último USER

    def add(protocol, src, dst, user, password, port):
        key = (protocol, src, dst, user, password)
        if key not in seen:
            seen.add(key)
            alerts.append(_alert(protocol, src, dst, user, password, port))

    for pkt in packets:
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        src, dst = pkt[IP].src, pkt[IP].dst
        tcp = pkt[TCP]
        payload = bytes(pkt[Raw].load)

        if tcp.dport == FTP_PORT:
            parsed = _ftp_command(payload)
            if parsed is None:
                continue
            command, arg = parsed
            flow = (src, dst, tcp.sport)
            if command == "USER":
                ftp_users[flow] = arg
            else:  # PASS
                add("FTP", src, dst, ftp_users.get(flow, "?"), arg, FTP_PORT)
            continue

        text = payload.decode("latin-1")
        found = _http_basic(text)
        if found:
            add("HTTP Basic", src, dst, *found, tcp.dport)
            continue
        found = _http_form(text)
        if found:
            add("HTTP form", src, dst, *found, tcp.dport)

    return alerts
