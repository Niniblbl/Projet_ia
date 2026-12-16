"""Anonymisation de logs avant de les donner à une IA.

Chaque donnée sensible (IP, adresse MAC, e-mail, numéro de téléphone, URI SIP,
nom d'utilisateur, mot de passe…) est remplacée par un jeton stable, par exemple
``<IP_1>`` ou ``<USER_2>``.

Le même objet ``Anonymizer`` est réutilisé pour tous les fichiers d'une analyse :
une même IP garde donc le même jeton d'un fichier à l'autre, ce qui permet à l'IA
de suivre un échange entre plusieurs traces (un appel SIP vu par deux équipements,
par exemple).

La table de correspondance reste sur la machine locale. Elle sert à remettre les
vraies valeurs dans la réponse de l'IA (``reidentify``) et peut être exportée en CSV.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    kind: str            # préfixe du jeton : IP, MAC, EMAIL…
    pattern: re.Pattern
    group: str = "value"  # groupe de l'expression qui contient la donnée à masquer


# L'ordre compte : les motifs les plus précis passent en premier, pour qu'une
# adresse e-mail ne soit pas découpée en « utilisateur » + « domaine », etc.
RULES: list[Rule] = [
    # Secrets écrits en clair : password=..., pwd: ..., secret "..."
    Rule("SECRET", re.compile(
        r"(?i)\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*\"?(?P<value>[^\s\",;]+)")),
    # URI SIP : sip:2041@192.0.2.10 -> on masque le numéro ou l'utilisateur ; l'hôte est traité par la règle IP.
    # Ainsi « 2041 » garde le même jeton, que l'URI se termine par :5060 ou non.
    Rule("SIP", re.compile(r"(?i)\bsips?:(?P<value>[^\s;>\"@:]+)@")),
    # E-mail : le domaine doit finir par des lettres (sinon un Call-ID « 8f2c41@10.0.0.1 » serait pris pour un e-mail)
    Rule("EMAIL", re.compile(r"(?P<value>\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b)")),
    Rule("MAC", re.compile(r"(?P<value>\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b)")),
    # IPv6 : 8 groupes, ou forme abrégée avec « :: ». Une heure comme 14:02:10 ne doit pas être prise pour une IPv6.
    Rule("IPV6", re.compile(
        r"(?P<value>(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|"
        r"(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?|::(?:[0-9A-Fa-f]{1,4}:?){1,7})(?![\w:]))")),
    Rule("IP", re.compile(
        r"(?P<value>\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b)")),
    # Numéros de téléphone : +33 6 12 34 56 78, 06.12.34.56.78, +442071234567…
    Rule("TEL", re.compile(r"(?P<value>(?<![\w.])(?:\+\d{2}[\s.-]?\d(?:[\s.-]?\d{2}){4}|0\d(?:[\s.-]?\d{2}){4}|\+\d{10,14})(?![\w.]))")),
    # Utilisateurs : "user admin", "for user bob", "login: alice", "username=carol"
    Rule("USER", re.compile(
        r"(?i)\b(?:for\s+(?:invalid\s+)?user|user(?:name)?|login|account)\b\s*[:=]?\s*\"?(?P<value>[A-Za-z][\w.-]{1,40})")),
]

# Mots trop génériques pour être des identifiants (évite de masquer "user is", "login failed"…)
_NOT_A_USER = {"is", "was", "has", "not", "failed", "failure", "successful", "success", "unknown",
               "from", "to", "the", "a", "an", "id", "name", "session", "logged", "locked"}


@dataclass
class Anonymizer:
    """Remplace les données sensibles par des jetons, de façon cohérente entre plusieurs fichiers."""

    rules: list[Rule] = field(default_factory=lambda: list(RULES))
    extra_names: set[str] = field(default_factory=set)   # noms propres trouvés par l'IA ou ajoutés à la main
    _forward: dict[tuple[str, str], str] = field(default_factory=dict)  # (type, valeur) -> jeton
    _backward: dict[str, str] = field(default_factory=dict)            # jeton -> valeur
    _counters: dict[str, int] = field(default_factory=dict)

    def token_for(self, kind: str, value: str) -> str:
        key = (kind, value.lower() if kind in {"EMAIL", "USER", "NAME", "SIP"} else value)
        if key not in self._forward:
            self._counters[kind] = self._counters.get(kind, 0) + 1
            token = f"<{kind}_{self._counters[kind]}>"
            self._forward[key] = token
            self._backward[token] = value
        return self._forward[key]

    def _apply_rule(self, rule: Rule, text: str) -> str:
        def repl(match: re.Match) -> str:
            value = match.group(rule.group)
            if value.startswith("<") and value.endswith(">"):  # déjà un jeton
                return match.group(0)
            if rule.kind == "USER" and value.lower() in _NOT_A_USER:
                return match.group(0)
            start, end = match.span(rule.group)
            offset = match.start()
            whole = match.group(0)
            return whole[: start - offset] + self.token_for(rule.kind, value) + whole[end - offset :]
        return rule.pattern.sub(repl, text)

    def anonymize(self, text: str) -> str:
        """Anonymise un texte. Peut être appelé plusieurs fois (un appel par fichier)."""
        for rule in self.rules:
            text = self._apply_rule(rule, text)
        # Noms propres ajoutés (par la détection IA ou à la main), du plus long au plus court
        for name in sorted(self.extra_names, key=len, reverse=True):
            text = re.sub(rf"(?i)(?<![<\w]){re.escape(name)}(?![\w>])", lambda m: self.token_for("NAME", m.group(0)), text)
        # Un utilisateur repéré une fois (« for user jdupont ») est masqué partout ailleurs (« saved by jdupont »)
        known = [(v, k) for (k, v) in self._forward if k == "USER"]
        for value, kind in sorted(known, key=lambda x: len(x[0]), reverse=True):
            text = re.sub(rf"(?i)(?<![<\w]){re.escape(value)}(?![\w>])", lambda m: self.token_for(kind, m.group(0)), text)
        return text

    def anonymize_files(self, files: dict[str, str]) -> dict[str, str]:
        """Anonymise plusieurs fichiers ensemble.

        Premier passage pour découvrir toutes les valeurs, second passage sur les originaux :
        un utilisateur repéré dans le 3e fichier est donc aussi masqué dans le 1er.
        """
        for text in files.values():
            self.anonymize(text)
        return {name: self.anonymize(text) for name, text in files.items()}

    def reidentify(self, text: str) -> str:
        """Remet les vraies valeurs à la place des jetons (à faire uniquement en local)."""
        return re.sub(r"<[A-Z0-9]+_\d+>", lambda m: self._backward.get(m.group(0), m.group(0)), text)

    @property
    def mapping(self) -> dict[str, str]:
        return dict(self._backward)

    def mapping_csv(self) -> str:
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["jeton", "type", "valeur_originale"])
        for token, value in self._backward.items():
            writer.writerow([token, token[1:].rsplit("_", 1)[0], value])
        return out.getvalue()

    @classmethod
    def from_csv(cls, content: str) -> "Anonymizer":
        """Recharge une table de correspondance (pour ré-identifier une réponse plus tard)."""
        anon = cls()
        for row in csv.DictReader(io.StringIO(content), delimiter=";"):
            token, kind, value = row["jeton"], row["type"], row["valeur_originale"]
            anon._backward[token] = value
            anon._forward[(kind, value.lower() if kind in {"EMAIL", "USER", "NAME", "SIP"} else value)] = token
            number = int(token[1:-1].rsplit("_", 1)[1])
            anon._counters[kind] = max(anon._counters.get(kind, 0), number)
        return anon
