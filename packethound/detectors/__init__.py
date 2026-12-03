"""Todos os detectores do PacketHound.

Cada detector é um módulo com:
    NAME    -> nome curto (str)
    detect(packets) -> list[Alert]

Para adicionar um detector novo, crie o arquivo e coloque-o em ALL.
"""

from packethound.detectors import arpspoof, bruteforce, cleartext, dns, portscan

ALL = [portscan, cleartext, bruteforce, arpspoof, dns]
