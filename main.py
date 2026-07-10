#lance l'analyse du log et retourne le résultat

from parser import read_log
from analyzer import analyze_log
import json

LOG_FILE = "logs/test_logs.txt"

def main():
    print("=== Analyse du log ===")
    log = read_log(LOG_FILE)
    print("Log chargé.")
    print("Analyse IA en cours...")
    result = analyze_log(log)
    print("\n===== RAPPORT =====\n")

    print(
        json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        )
    )


if __name__ == "__main__":
    main()