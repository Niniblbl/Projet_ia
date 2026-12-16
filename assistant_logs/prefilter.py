"""Réduction d'un log avant l'analyse.

Sur un serveur sans GPU, un modèle comme qwen3:14b lit quelques dizaines de lignes
par seconde : lui envoyer un log de 50 000 lignes prend des heures et dépasse de
toute façon sa fenêtre de contexte. On garde donc l'essentiel :

1. les lignes qui signalent un problème (error, fail, timeout, down…) ;
2. quelques lignes autour de chacune, pour le contexte ;
3. les lignes identiques ne sont gardées qu'une fois, avec le nombre de répétitions.

Si le résultat est encore trop long, on garde le début et la fin et on indique
combien de lignes ont été coupées au milieu.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

INTERESTING = re.compile(
    r"(?i)\b(error|err|fail(ed|ure)?|fatal|critical|crit|alert|emerg|warn(ing)?|timeout|timed out|"
    r"denied|refused|reject(ed)?|down|lost|unreachable|reset|retry|retransmi\w*|exception|panic|"
    r"overflow|high|exceed\w*|invalid|abort\w*|drop(ped)?|"
    r"4\d\d [A-Z]|5\d\d [A-Z]|BYE|CANCEL)\b"
)

# Les horodatages et identifiants changeants empêchent de voir que deux lignes sont « les mêmes ».
# (les petits nombres sont gardés : « VLAN 20 » et « VLAN 30 » ne sont pas la même ligne)
_VOLATILE = re.compile(
    r"\d{4}-\d{2}-\d{2}[ T]?|\b\d{1,2}:\d{2}(:\d{2})?(\.\d+)?\b|\b0x[0-9a-f]+\b|\b\d{4,}\b", re.I)


@dataclass
class FilterStats:
    total_lines: int
    kept_lines: int
    duplicates_merged: int
    truncated: int


def _signature(line: str) -> str:
    return _VOLATILE.sub("#", line.strip())


def reduce_log(text: str, context: int = 2, max_chars: int = 12000) -> tuple[str, FilterStats]:
    lines = text.splitlines()
    keep = set()
    for i, line in enumerate(lines):
        if INTERESTING.search(line):
            keep.update(range(max(0, i - context), min(len(lines), i + context + 1)))
    if not keep:  # rien de suspect : on envoie un échantillon pour que l'IA puisse le confirmer
        keep = set(range(min(len(lines), 40)))

    out, seen, merged, previous = [], {}, 0, -2
    for i in sorted(keep):
        line = lines[i].rstrip()
        if not line:
            continue
        sig = _signature(line)
        if sig in seen:
            seen[sig][1] += 1
            merged += 1
            continue
        if i > previous + 1 and out:
            out.append("[...]")
        seen[sig] = [len(out), 1]
        out.append(line)
        previous = i
    for index, count in seen.values():
        if count > 1:
            out[index] += f"   (x{count})"

    result = "\n".join(out)
    truncated = 0
    if len(result) > max_chars:
        half = max_chars // 2
        head, tail = result[:half], result[-half:]
        truncated = result[half:-half].count("\n")
        result = f"{head}\n[... {truncated} lignes coupées pour tenir dans le contexte du modèle ...]\n{tail}"
    return result, FilterStats(len(lines), len(out), merged, truncated)
