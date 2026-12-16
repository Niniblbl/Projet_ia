"""Ligne de commande.

    python -m assistant_logs analyser exemples/switch.log --profil reseau
    python -m assistant_logs analyser exemples/appel_*.log --profil sip --question "Pourquoi l'appel coupe ?"
    python -m assistant_logs anonymiser exemples/*.log -o sortie/ --zip
    python -m assistant_logs reidentifier reponse.txt --table sortie/correspondance.csv
    python -m assistant_logs modeles
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import zipfile
from pathlib import Path

from .anonymizer import Anonymizer
from .llm import LLMError, OllamaClient, parse_json_answer
from .prefilter import reduce_log
from .prompts import ANSWER_SCHEMA, NAME_DETECTION, PROFILES, build_messages
from .report import to_markdown


def read_files(paths: list[str]) -> dict[str, str]:
    files = {}
    for path in paths:
        p = Path(path)
        if not p.is_file():
            raise SystemExit(f"Fichier introuvable : {path}")
        files[p.name] = p.read_text(encoding="utf-8", errors="replace")
    return files


def anonymize_all(files: dict[str, str], anon: Anonymizer, client: OllamaClient | None) -> dict[str, str]:
    """Anonymise tous les fichiers avec la même table, puis (option) demande à l'IA locale les noms propres."""
    result = anon.anonymize_files(files)
    if client is not None:
        for text in result.values():
            sample = text[:6000]
            try:
                answer = client.chat_json([{"role": "user", "content": NAME_DETECTION + sample}])
                anon.extra_names.update(n.strip() for n in answer.get("noms", []) if len(n.strip()) > 2)
            except LLMError as err:
                print(f"Détection des noms ignorée : {err}", file=sys.stderr)
        result = anon.anonymize_files(files)
    return result


def reidentify_obj(obj, anon: Anonymizer):
    """Remet les vraies valeurs dans toutes les chaînes d'une réponse JSON."""
    if isinstance(obj, str):
        return anon.reidentify(obj)
    if isinstance(obj, list):
        return [reidentify_obj(v, anon) for v in obj]
    if isinstance(obj, dict):
        return {k: reidentify_obj(v, anon) for k, v in obj.items()}
    return obj


def cmd_analyser(args) -> int:
    client = OllamaClient(url=args.ollama, model=args.modele, timeout=args.timeout, num_ctx=args.contexte)
    files = read_files(args.fichiers)
    anon = Anonymizer(extra_names=set(filter(None, (args.noms or "").split(","))))
    prepared = files if args.sans_anonymisation else anonymize_all(files, anon, client if args.detecter_noms else None)

    budget = max(2000, args.max_caracteres // len(prepared))
    reduced, total, sent = {}, 0, 0
    for name, text in prepared.items():
        reduced[name], stats = reduce_log(text, context=args.contexte_lignes, max_chars=budget)
        total += stats.total_lines
        sent += stats.kept_lines
    print(f"{len(files)} fichier(s), {sent} lignes gardées sur {total}. Analyse avec {client.model}…", file=sys.stderr)

    started = time.time()
    try:
        analysis = client.chat_json(build_messages(args.profil, reduced, args.question), ANSWER_SCHEMA)
    except LLMError as err:
        print(err, file=sys.stderr)
        return 2
    if not args.sans_anonymisation:
        analysis = reidentify_obj(analysis, anon)  # les vraies valeurs ne reviennent qu'ici, en local

    meta = {"fichiers": list(files), "profil": args.profil, "modele": client.model, "lignes_totales": total,
            "lignes_envoyees": sent, "anonymise": not args.sans_anonymisation, "duree": time.time() - started}
    output = json.dumps(analysis, ensure_ascii=False, indent=2) if args.json else to_markdown(analysis, meta)
    if args.sortie:
        Path(args.sortie).write_text(output, encoding="utf-8")
        print(f"Rapport écrit dans {args.sortie}", file=sys.stderr)
    else:
        print(output)
    return 0


def cmd_anonymiser(args) -> int:
    files = read_files(args.fichiers)
    anon = Anonymizer(extra_names=set(filter(None, (args.noms or "").split(","))))
    client = OllamaClient(url=args.ollama, model=args.modele) if args.detecter_noms else None
    result = anonymize_all(files, anon, client)

    out = Path(args.sortie)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in result.items():
        # Extension .txt : certaines IA en ligne refusent les .log ou les fichiers sans extension
        target = out / (Path(name).stem + "_anonymise.txt")
        target.write_text(text, encoding="utf-8")
        written.append(target)
    table = out / "correspondance.csv"
    table.write_text(anon.mapping_csv(), encoding="utf-8")
    print(f"{len(written)} fichier(s) anonymisé(s) dans {out}/, {len(anon.mapping)} valeurs remplacées.")
    print(f"Table de correspondance : {table} (à garder pour toi, ne jamais l'envoyer avec les logs)")
    if args.zip:
        archive = out / "logs_anonymises.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for path in written:
                z.write(path, path.name)
        print(f"Archive prête à envoyer : {archive}")
    return 0


def cmd_reidentifier(args) -> int:
    anon = Anonymizer.from_csv(Path(args.table).read_text(encoding="utf-8"))
    text = sys.stdin.read() if args.reponse == "-" else Path(args.reponse).read_text(encoding="utf-8")
    try:  # si c'est du JSON, on le garde en JSON
        print(json.dumps(reidentify_obj(parse_json_answer(text), anon), ensure_ascii=False, indent=2))
    except LLMError:
        print(anon.reidentify(text))
    return 0


def cmd_modeles(args) -> int:
    try:
        for name in OllamaClient(url=args.ollama).list_models():
            print(name)
    except LLMError as err:
        print(err, file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="assistant_logs",
                                description="Analyse de logs par une IA locale (Ollama), avec anonymisation.")
    p.add_argument("--ollama", default="http://localhost:11434", help="adresse du serveur Ollama")
    sub = p.add_subparsers(dest="commande", required=True)

    a = sub.add_parser("analyser", help="anonymise, réduit et fait analyser un ou plusieurs logs")
    a.add_argument("fichiers", nargs="+")
    a.add_argument("--profil", choices=list(PROFILES), default="generique",
                   help="type de log : " + ", ".join(f"{k} ({v['label']})" for k, v in PROFILES.items()))
    a.add_argument("--question", help="ce que tu cherches à comprendre, en une phrase")
    a.add_argument("--modele", default="qwen3:14b", help="modèle Ollama (défaut : qwen3:14b)")
    a.add_argument("--noms", help="noms à masquer en plus, séparés par des virgules (client, collègue…)")
    a.add_argument("--detecter-noms", action="store_true", help="demande aussi à l'IA locale de repérer les noms propres")
    a.add_argument("--sans-anonymisation", action="store_true", help="envoie les logs tels quels (IA locale seulement)")
    a.add_argument("--max-caracteres", type=int, default=12000, help="taille maximale envoyée au modèle")
    a.add_argument("--contexte-lignes", type=int, default=2, help="lignes gardées autour de chaque erreur")
    a.add_argument("--contexte", type=int, default=8192, help="fenêtre de contexte du modèle (num_ctx)")
    a.add_argument("--timeout", type=int, default=1800, help="temps maximum d'attente en secondes")
    a.add_argument("--json", action="store_true", help="sortie JSON au lieu du rapport Markdown")
    a.add_argument("-o", "--sortie", help="fichier où écrire le rapport")
    a.set_defaults(func=cmd_analyser)

    n = sub.add_parser("anonymiser", help="anonymise des logs pour les partager (avec une IA en ligne par exemple)")
    n.add_argument("fichiers", nargs="+")
    n.add_argument("-o", "--sortie", default="anonymise", help="dossier de sortie")
    n.add_argument("--noms", help="noms à masquer en plus, séparés par des virgules")
    n.add_argument("--detecter-noms", action="store_true", help="demande à l'IA locale de repérer les noms propres")
    n.add_argument("--modele", default="qwen3:14b")
    n.add_argument("--zip", action="store_true", help="crée aussi une archive ZIP des fichiers anonymisés")
    n.set_defaults(func=cmd_anonymiser)

    r = sub.add_parser("reidentifier", help="remet les vraies valeurs dans la réponse d'une IA")
    r.add_argument("reponse", help="fichier contenant la réponse (ou - pour la coller dans le terminal)")
    r.add_argument("--table", required=True, help="correspondance.csv produit par « anonymiser »")
    r.set_defaults(func=cmd_reidentifier)

    m = sub.add_parser("modeles", help="liste les modèles installés dans Ollama")
    m.set_defaults(func=cmd_modeles)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
