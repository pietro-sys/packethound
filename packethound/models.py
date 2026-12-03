"""Estruturas de dados compartilhadas por todos os detectores."""

from dataclasses import dataclass, field


@dataclass
class Alert:
    """Um ataque (ou suspeita) encontrado na captura."""

    detector: str      # qual detector encontrou, ex.: "portscan"
    severity: str      # "baixa", "media" ou "alta"
    src: str           # IP de quem atacou
    dst: str           # IP de quem foi atacado
    message: str       # explicação curta, para humanos
    details: dict = field(default_factory=dict)  # dados extras (portas, contagens...)

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.detector}: {self.src} -> {self.dst} | {self.message}"
