"""Funções usadas por mais de um detector."""

import math
from collections import Counter


def max_in_window(times, window=60) -> int:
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


def shannon_entropy(text: str) -> float:
    """Entropia de Shannon, em bits por caractere: mede o quão "aleatório" é um texto.

        "aaaaaaaa"          -> 0.0   (nenhuma surpresa)
        "google"            -> ~1.9  (palavra comum)
        "mzxw6ytboi3dmnzq"  -> ~3.5+ (parece dado codificado)
    """
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
