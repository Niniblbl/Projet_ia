"""Tests. Ollama est remplacé par un faux serveur local : pas besoin de modèle pour les lancer.

    python -m pytest
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from assistant_logs.anonymizer import Anonymizer
from assistant_logs.cli import main
from assistant_logs.llm import LLMError, OllamaClient, parse_json_answer
from assistant_logs.prefilter import reduce_log
from assistant_logs.prompts import build_messages

EXEMPLES = Path(__file__).parent.parent / "exemples"


# ------------------------------------------------------------ anonymisation

def test_same_value_same_token_across_files():
    anon = Anonymizer()
    out = anon.anonymize_files({
        "a.log": "INVITE sip:2041@10.0.0.5 from 10.0.0.5",
        "b.log": "RTP timeout from 10.0.0.5:32000",
    })
    assert out["a.log"] == "INVITE sip:<SIP_1>@<IP_1> from <IP_1>"
    assert out["b.log"] == "RTP timeout from <IP_1>:32000"


def test_detects_common_sensitive_data():
    text = ("user=alice password=Sup3r! mail bob@example.com mac 00:1a:2b:3c:4d:5e "
            "tel +33 6 12 34 56 78 ipv6 2001:db8::1")
    out = Anonymizer().anonymize(text)
    for secret in ["alice", "Sup3r!", "bob@example.com", "00:1a:2b", "+33 6 12", "2001:db8::1"]:
        assert secret not in out, secret


def test_times_and_call_ids_are_not_mistaken():
    out = Anonymizer().anonymize("14:02:10.101 Call-ID: 8f2c41@10.10.5.21")
    assert out.startswith("14:02:10.101")      # une heure n'est pas une IPv6
    assert "8f2c41@<IP_1>" in out               # un Call-ID n'est pas un e-mail


def test_user_found_once_is_masked_everywhere():
    anon = Anonymizer()
    out = anon.anonymize_files({"1": "Config saved by jdupont", "2": "Authentication failed for user jdupont"})
    assert "jdupont" not in out["1"] and "jdupont" not in out["2"]


def test_common_words_are_not_users():
    assert Anonymizer().anonymize("login failed for unknown reason") == "login failed for unknown reason"


def test_extra_names_and_reidentify():
    anon = Anonymizer(extra_names={"Marie Lefebvre"})
    masked = anon.anonymize('From: "Marie Lefebvre" <sip:2041@10.10.5.21>')
    assert "Marie" not in masked
    assert anon.reidentify(masked) == 'From: "Marie Lefebvre" <sip:2041@10.10.5.21>'


def test_mapping_csv_roundtrip():
    anon = Anonymizer()
    masked = anon.anonymize("for user admin from 192.0.2.1")
    again = Anonymizer.from_csv(anon.mapping_csv())
    assert again.reidentify(masked) == "for user admin from 192.0.2.1"
    assert again.anonymize("from 192.0.2.1") == "from <IP_1>"  # la numérotation continue au même endroit


# ------------------------------------------------------------ réduction

def test_reduce_keeps_errors_and_merges_duplicates():
    log = "\n".join(["boot ok"] * 50 + ["2026-12-10 09:31:40 Port 1/24 link down"] * 3 + ["all good"] * 50)
    reduced, stats = reduce_log(log, context=1)
    assert "link down   (x3)" in reduced
    assert stats.kept_lines < 10 and stats.duplicates_merged >= 2


def test_reduce_truncates_long_logs():
    log = "\n".join(f"line {i} ERROR something broke number {i * 7919}" for i in range(5000))
    reduced, stats = reduce_log(log, max_chars=3000)
    assert len(reduced) < 3200 and stats.truncated > 0


# ------------------------------------------------------------ modèle

def test_parse_json_answer_tolerates_wrapping():
    assert parse_json_answer('<think>hmm</think>\n```json\n{"a": 1}\n```') == {"a": 1}
    with pytest.raises(LLMError):
        parse_json_answer("pas du json")


def test_prompt_contains_profile_and_files():
    messages = build_messages("sip", {"appel.log": "INVITE ..."}, "pourquoi ça coupe ?")
    assert "SIP" in messages[0]["content"] and "appel.log" in messages[1]["content"]
    assert "pourquoi ça coupe" in messages[1]["content"]


class FakeOllama(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.received.append(body)
        user = body["messages"][-1]["content"]
        answer = {
            "resume": "Le lien du port 1/1/24 est instable ; tentatives depuis <IP_1>.",
            "gravite": "HAUTE",
            "evenements": ["Échecs de connexion de <USER_1> depuis <IP_1>"],
            "impact_possible": [], "causes_probables": [{"cause": "câble", "indices": "CRC", "confiance": "moyenne"}],
            "verifications": [], "informations_manquantes": [],
        }
        assert "192.0.2.44" not in user and "jdupont" not in user  # rien de sensible ne sort
        payload = json.dumps({"message": {"content": json.dumps(answer)}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_ollama():
    server = HTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_full_analysis_is_anonymized_then_reidentified(fake_ollama, tmp_path):
    report = tmp_path / "rapport.md"
    code = main(["--ollama", fake_ollama, "analyser", str(EXEMPLES / "switch.log"), "--profil", "reseau", "-o", str(report)])
    assert code == 0
    text = report.read_text(encoding="utf-8")
    assert "192.0.2.44" in text and "admin" in text   # vraies valeurs remises en local
    assert "<IP_1>" not in text and "<USER_1>" not in text
    sent = FakeOllama.received[-1]
    assert sent["format"]["type"] == "object" and sent["think"] is False


def test_unreachable_ollama_gives_clear_error():
    with pytest.raises(LLMError, match="Impossible de joindre Ollama"):
        OllamaClient(url="http://127.0.0.1:9", timeout=2).chat_json([{"role": "user", "content": "x"}])


def test_anonymiser_command_writes_files_and_table(tmp_path):
    assert main(["anonymiser", *map(str, EXEMPLES.glob("appel_*.log")), "-o", str(tmp_path), "--zip"]) == 0
    assert (tmp_path / "correspondance.csv").exists() and (tmp_path / "logs_anonymises.zip").exists()
    assert "10.10.5.21" not in (tmp_path / "appel_poste_anonymise.txt").read_text(encoding="utf-8")
