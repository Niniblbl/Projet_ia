"""Dialogue avec Ollama, le serveur de modèles qui tourne en local.

On n'utilise que la bibliothèque standard (urllib) : rien à installer à part Ollama.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass


class LLMError(RuntimeError):
    pass


@dataclass
class OllamaClient:
    url: str = "http://localhost:11434"
    model: str = "qwen3:14b"
    timeout: int = 1800        # sans GPU, une analyse peut prendre plusieurs minutes
    num_ctx: int = 8192        # taille du contexte : plus grand = plus de RAM utilisée
    temperature: float = 0.1   # réponses stables et factuelles

    def _post(self, path: str, payload: dict) -> dict:
        request = urllib.request.Request(
            self.url.rstrip("/") + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")
            if err.code == 404 and "model" in detail:
                raise LLMError(f"Modèle « {self.model} » introuvable. Lance : ollama pull {self.model}") from err
            raise LLMError(f"Ollama a répondu {err.code} : {detail[:200]}") from err
        except urllib.error.URLError as err:
            raise LLMError(f"Impossible de joindre Ollama sur {self.url} ({err.reason}). "
                           f"Vérifie qu'il tourne : ollama serve") from err
        except TimeoutError as err:
            raise LLMError(f"Pas de réponse au bout de {self.timeout} s. Réduis le log ou augmente --timeout.") from err

    def chat_json(self, messages: list[dict], schema: dict | None = None) -> dict:
        """Envoie la conversation et renvoie la réponse du modèle, décodée en JSON."""
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": schema or "json",
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx},
        }
        # Les modèles qwen3 « réfléchissent » avant de répondre : utile, mais très lent sur CPU.
        if self.model.startswith("qwen3"):
            payload["think"] = False
        data = self._post("/api/chat", payload)
        return parse_json_answer(data.get("message", {}).get("content", ""))

    def list_models(self) -> list[str]:
        request = urllib.request.Request(self.url.rstrip("/") + "/api/tags")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return [m["name"] for m in json.loads(response.read())["models"]]
        except (urllib.error.URLError, TimeoutError) as err:
            raise LLMError(f"Impossible de joindre Ollama sur {self.url}.") from err


def parse_json_answer(text: str) -> dict:
    """Décode la réponse du modèle, même s'il l'a entourée de texte ou de ```json ... ```."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, flags=re.S)
    if match:
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            pass
    raise LLMError("La réponse du modèle n'est pas un JSON valide :\n" + text[:500])
