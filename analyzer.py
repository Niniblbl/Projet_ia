#envoie le log à l'IA pour analyse

import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5:3b"

def analyze_log(log_content):
    prompt = f"""
Tu es un ingénieur support niveau 3 spécialisé dans les équipements réseau Alcatel-Lucent Enterprise.
Analyse uniquement les informations présentes dans le log.

Règles importantes :
- Ne jamais inventer d'informations.
- Ne jamais affirmer une cause certaine.
- Sépare toujours les faits observés et les hypothèses.
- Si une information manque, indique "inconnu".

Réponds UNIQUEMENT avec un JSON valide suivant cette structure :

{{
    "equipement": "",
    "evenements_detectes": [],
    "gravite": "",
    "causes_probables": [],
    "commandes_recommandees": [],
    "resume_support": ""
}}

Voici le log :

{log_content}
"""
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False
        }
    )
    if response.status_code != 200:
        raise Exception("Erreur Ollama")
    result = response.json()["response"]

    try:
        return json.loads(result)
    except json.JSONDecodeError:
        return {
            "erreur": "La réponse IA n'est pas un JSON valide",
            "reponse_brute": result
        }