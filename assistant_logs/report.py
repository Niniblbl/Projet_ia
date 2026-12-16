"""Mise en forme de l'analyse en Markdown (lisible dans un terminal, sur GitHub ou dans Open WebUI)."""

from __future__ import annotations

from datetime import datetime


def to_markdown(analysis: dict, meta: dict) -> str:
    def items(key):
        values = analysis.get(key) or []
        return "\n".join(f"- {v}" for v in values) if values else "- (rien)"

    causes = analysis.get("causes_probables") or []
    cause_lines = "\n".join(
        f"- **{c.get('cause', '?')}** (confiance {c.get('confiance', '?')})  \n  Indices : {c.get('indices', '')}"
        if isinstance(c, dict) else f"- {c}"
        for c in causes
    ) or "- (aucune cause identifiée)"

    files = ", ".join(meta["fichiers"])
    return f"""# Analyse de logs — gravité {analysis.get('gravite', '?')}

{analysis.get('resume', '')}

_Fichiers : {files} · profil {meta['profil']} · modèle {meta['modele']} · \
{meta['lignes_envoyees']} lignes envoyées sur {meta['lignes_totales']} · \
{'données anonymisées' if meta['anonymise'] else 'sans anonymisation'} · \
{datetime.now():%d/%m/%Y %H:%M} · durée {meta['duree']:.0f} s_

## Ce qui a été observé
{items('evenements')}

## Impact possible
{items('impact_possible')}

## Causes probables
{cause_lines}

## À vérifier ensuite
{items('verifications')}

## Ce qui manque pour conclure
{items('informations_manquantes')}

---
_Analyse produite par un modèle de langage : à vérifier avant toute action sur la production._
"""
