"""Counts the lines of code of each corpus repository.

Walks the local clone of each repository in settings.py (expected next to this
project's directory), skipping version-control, dependency, and build
directories, and counts the lines of source files (Python, Java, JavaScript,
TypeScript, HTML, CSS, C, C++, Go, Rust, Kotlin, Ruby, and PHP). Writes
repositories_loc.csv to the working directory and logs the total.

Usage (from inside fork_attack/):
    python locki.py
"""
import os
import logging
from pathlib import Path
import pandas as pd

from settings import repositories

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# The clones are expected next to this project's directory, as in deps_count.py
current_path = Path(os.path.dirname(os.path.realpath(__file__)))
path = current_path.parent.parent

# Directories not counted as code
IGNORE_DIRS = {
    '.git', '.github', 'node_modules', 'venv', '.venv',
    '__pycache__', 'dist', 'build', 'target', 'out'
}

# Extensions counted as source code
ALLOWED_EXTENSIONS = {
    '.py', '.java', '.js', '.ts', '.html', '.css',
    '.c', '.cpp', '.h', '.go', '.rs', '.kt', '.rb', '.php'
}

def count_lines_in_file(filepath):
    """Returns the number of lines of a file (0 if it cannot be read)."""
    try:
        # errors='ignore' keeps a stray binary file from stopping the count
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            return sum(1 for _ in f)
    except Exception as e:
        logger.debug(f"Não foi possível ler {filepath}: {e}")
        return 0

def count_loc_for_repo(repo_path):
    """Walks a repository clone and sums the lines of its source files."""
    total_loc = 0
    if not os.path.exists(repo_path):
        logger.warning(f"Diretório não encontrado localmente: {repo_path}")
        return 0

    for root, dirs, files in os.walk(repo_path):
        # Pruning 'dirs' in place keeps os.walk out of the skipped directories
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]

        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in ALLOWED_EXTENSIONS:
                filepath = os.path.join(root, file)
                total_loc += count_lines_in_file(filepath)

    return total_loc

def main():
    results = []
    grand_total_loc = 0

    for repo_config in repositories:
        repo_str = repo_config[0]
        url_parts = repo_str.replace("https://github.com/", "").split("/")
        repo_name = url_parts[1]

        # Local clone of the repository
        repo_path = os.path.join(path, repo_name)

        logger.info(f"Contando LOC para {repo_name}...")
        loc = count_loc_for_repo(repo_path)
        logger.info(f"Total LOC para {repo_name}: {loc}")

        grand_total_loc += loc

        results.append({
            "repo_name": repo_name,
            "repository_url": repo_str,
            "total_loc": loc
        })

    df = pd.DataFrame(results)
    output_filename = "repositories_loc.csv"

    df.to_csv(output_filename, index=False)

    logger.info("=" * 50)
    logger.info(f"SOMA TOTAL DE LINHAS DE CÓDIGO (LOC): {grand_total_loc}")
    logger.info("=" * 50)
    logger.info(f"Processo finalizado. Resultados detalhados salvos em {output_filename}")

if __name__ == '__main__':
    main()