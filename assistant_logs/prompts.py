"""Consignes données au modèle, selon le type de log analysé.

Le modèle doit répondre en JSON avec une structure fixe : c'est ce qui permet
de produire un rapport propre et de vérifier que la réponse est exploitable.
"""

COMMON_RULES = """\
Règles :
- Base-toi uniquement sur ce qui est écrit dans les logs. Si une information manque, dis-le.
- Ne présente jamais un symptôme comme une cause certaine : sépare ce que tu observes,
  l'impact possible et les causes probables.
- Les valeurs du type <IP_1>, <USER_2>, <TEL_3> sont des données anonymisées : réutilise
  ces jetons tels quels dans ta réponse, sans essayer de deviner les vraies valeurs.
- Les lignes suivies de (xN) ont été vues N fois ; [...] indique des lignes retirées.
- Réponds en français.
"""

SEVERITY = """\
Gravité :
- CRITIQUE : panne ou interruption de service probable
- HAUTE : risque important pour la production
- MOYENNE : problème à investiguer
- FAIBLE : information sans impact apparent
"""

PROFILES = {
    "reseau": {
        "label": "Équipement réseau (switch, routeur)",
        "role": "Tu es ingénieur support réseau de niveau 3. Tu analyses les logs d'un équipement réseau "
                "(commutateur ou routeur) pour aider un collègue à diagnostiquer un incident.",
        "hints": "Pense aux liens et ports (up/down, erreurs CRC), au spanning-tree, aux VLAN, à la charge CPU "
                 "et mémoire, à l'authentification. Propose des commandes de diagnostic adaptées.",
    },
    "sip": {
        "label": "Trace SIP / téléphonie sur IP",
        "role": "Tu es ingénieur support en téléphonie sur IP. Tu analyses une trace SIP pour comprendre "
                "pourquoi un appel ou un enregistrement a échoué.",
        "hints": "Reconstitue le déroulé (REGISTER, INVITE, 1xx, 2xx, ACK, BYE) en t'appuyant sur les Call-ID. "
                 "Relève les codes d'erreur (401/403/404/408/486/488/5xx), les retransmissions, les problèmes "
                 "de SDP (codecs, adresses média) et de NAT.",
    },
    "systeme": {
        "label": "Serveur Linux / application",
        "role": "Tu es administrateur système Linux. Tu analyses les logs d'un serveur ou d'une application.",
        "hints": "Pense aux services qui redémarrent, aux erreurs disque et mémoire (OOM), aux problèmes de "
                 "certificats, de DNS, de droits, et aux tentatives de connexion suspectes.",
    },
    "generique": {
        "label": "Autre",
        "role": "Tu es ingénieur support. Tu analyses des logs pour aider un collègue à résoudre un incident.",
        "hints": "Identifie la chronologie, les erreurs et ce qui les relie.",
    },
}

ANSWER_FORMAT = """\
Réponds uniquement avec un objet JSON de cette forme :
{
  "resume": "deux ou trois phrases pour un collègue pressé",
  "gravite": "CRITIQUE | HAUTE | MOYENNE | FAIBLE",
  "evenements": ["ce qui est observé, avec l'heure si elle est connue"],
  "impact_possible": ["..."],
  "causes_probables": [{"cause": "...", "indices": "lignes ou éléments qui vont dans ce sens", "confiance": "forte | moyenne | faible"}],
  "verifications": ["commandes ou contrôles à faire ensuite, du plus utile au moins utile"],
  "informations_manquantes": ["ce qu'il faudrait de plus pour conclure"]
}
"""

# Schéma JSON passé à Ollama (paramètre "format") pour forcer une réponse bien formée.
ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "resume": {"type": "string"},
        "gravite": {"type": "string", "enum": ["CRITIQUE", "HAUTE", "MOYENNE", "FAIBLE"]},
        "evenements": {"type": "array", "items": {"type": "string"}},
        "impact_possible": {"type": "array", "items": {"type": "string"}},
        "causes_probables": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"cause": {"type": "string"}, "indices": {"type": "string"},
                               "confiance": {"type": "string"}},
                "required": ["cause", "indices", "confiance"],
            },
        },
        "verifications": {"type": "array", "items": {"type": "string"}},
        "informations_manquantes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["resume", "gravite", "evenements", "impact_possible", "causes_probables", "verifications",
                 "informations_manquantes"],
}

NAME_DETECTION = """\
Voici un extrait de log. Liste les noms de personnes et d'entreprises clientes qui y apparaissent
(pas les noms de produits, de protocoles ni de commandes). Réponds uniquement en JSON :
{"noms": ["..."]}
Si tu n'en trouves aucun, réponds {"noms": []}.

Extrait :
"""


def build_messages(profile: str, files: dict[str, str], question: str | None = None) -> list[dict]:
    """Construit la conversation envoyée au modèle : consignes système + logs (déjà anonymisés et réduits)."""
    p = PROFILES.get(profile, PROFILES["generique"])
    system = "\n".join([p["role"], p["hints"], "", COMMON_RULES, SEVERITY, ANSWER_FORMAT])
    parts = []
    for name, content in files.items():
        parts.append(f"===== Fichier : {name} =====\n{content}")
    user = "\n\n".join(parts)
    if question:
        user = f"Question du collègue : {question}\n\n{user}"
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]
