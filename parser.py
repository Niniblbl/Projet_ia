#lis le fichier de logs

from pathlib import Path


def read_log(file_path):
    """
    Lit un fichier de log et retourne son contenu.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Fichier introuvable : {file_path}")
    with open(path, "r", encoding="utf-8") as file:
        return file.read()