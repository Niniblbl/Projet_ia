#envoie le log à l'IA pour analyse

import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5:3b"

def analyze_log(log_content):
    prompt = f"""
Tu es un ingénieur support niveau 3 Alcatel-Lucent Enterprise spécialisé OmniSwitch.
Tu analyses des logs réseau pour aider un ingénieur support.

Règles :
- Analyse uniquement les informations présentes.
- Ne transforme jamais un symptôme en cause certaine.
- Sépare :
  1. événements observés
  2. impact possible
  3. causes probables.
- Les commandes proposées doivent être des commandes réseau pertinentes.

Pour la gravité utilise :
- CRITIQUE : panne ou interruption probable
- HAUTE : risque important sur production
- MOYENNE : problème nécessitant investigation
- FAIBLE : information sans impact apparent

Réponds uniquement en JSON :

{{
"equipement": "",
"gravite": "",
"evenements_detectes": [],
"impact_possible": [],
"causes_probables": [],
"commandes_recommandees": [],
"resume_support": ""
}}

Log :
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