"""Counts the dependencies each corpus repository declares, by parsing its manifests.

Walks the local clone of each repository in settings.py (expected next to this
project's directory) and counts the entries of poetry.lock, Pipfile.lock, or
requirements.txt for Python, in that order of preference, and of
package-lock.json or package.json for Node. Writes
repositories_static_deps_count.csv to the working directory.

Usage (from inside fork_attack/):
    python deps_count.py
"""
import os
import json
import logging
from pathlib import Path
import pandas as pd

from settings import repositories

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

current_path = Path(os.path.dirname(os.path.realpath(__file__)))
path = current_path.parent.parent

# Directories skipped by the walk
IGNORE_DIRS = {'.git', 'venv', '.venv', 'node_modules', '__pycache__'}

# --- Static manifest parsers ---

def count_requirements_txt(filepath):
    """Counts the requirement lines of a requirements.txt (declared dependencies only)."""
    count = 0
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                # Skips blank lines, comments, pip options, and VCS links
                if line and not line.startswith('#') and not line.startswith('-') and not line.startswith('git+'):
                    count += 1
    except Exception as e:
        logger.debug(f"Erro ao ler {filepath}: {e}")
    return count

def count_pipfile_lock(filepath):
    """Counts the packages of a Pipfile.lock (direct and transitive)."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return len(data.get('default', {})) + len(data.get('develop', {}))
    except Exception as e:
        return 0

def count_poetry_lock(filepath):
    """Counts the [[package]] blocks of a poetry.lock (direct and transitive)."""
    count = 0
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip() == "[[package]]":
                    count += 1
    except Exception as e:
        return 0
    return count

def count_package_lock_json(filepath):
    """Counts the packages of an npm package-lock.json (direct and transitive)."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if 'packages' in data: # v2 e v3
                return max(0, len(data['packages']) - 1)
            elif 'dependencies' in data: # v1
                return len(data['dependencies'])
    except Exception as e:
        return 0
    return 0

def count_package_json(filepath):
    """Counts the direct dependencies of a package.json, used when there is no npm lockfile."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return len(data.get('dependencies', {})) + len(data.get('devDependencies', {}))
    except Exception as e:
        return 0

# --- FLUXO PRINCIPAL ---

def main():
    results = []

    grand_total_python = 0
    grand_total_node = 0

    for repo_config in repositories:
        repo_str = repo_config[0]
        url_parts = repo_str.replace("https://github.com/", "").split("/")
        repo_name = url_parts[1]
        repo_path = os.path.join(path, repo_name)

        if not os.path.exists(repo_path):
            logger.warning(f"Diretório não encontrado: {repo_name}")
            continue

        logger.info(f"Analisando manifestos em {repo_name}...")

        counts = {
            "poetry.lock": 0,
            "Pipfile.lock": 0,
            "requirements.txt": 0,
            "package-lock.json": 0,
            "package.json": 0
        }

        # Walk the repository's files
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]

            for file in files:
                filepath = os.path.join(root, file)
                if file == "poetry.lock":
                    counts[file] += count_poetry_lock(filepath)
                elif file == "Pipfile.lock":
                    counts[file] += count_pipfile_lock(filepath)
                elif file == "requirements.txt":
                    counts[file] += count_requirements_txt(filepath)
                elif file == "package-lock.json":
                    counts[file] += count_package_lock_json(filepath)
                elif file == "package.json":
                    counts[file] += count_package_json(filepath)

        # Python: use the most complete manifest only, so the same dependency is not counted twice
        python_deps = 0
        python_method = "Nenhum"

        if counts["poetry.lock"] > 0:
            python_deps = counts["poetry.lock"]
            python_method = "Poetry Lock (Completo)"
        elif counts["Pipfile.lock"] > 0:
            python_deps = counts["Pipfile.lock"]
            python_method = "Pipfile Lock (Completo)"
        elif counts["requirements.txt"] > 0:
            python_deps = counts["requirements.txt"]
            python_method = "requirements.txt (Apenas declaradas)"

        # Node: same preference, lockfile first
        node_deps = 0
        node_method = "Nenhum"
        if counts["package-lock.json"] > 0:
            node_deps = counts["package-lock.json"]
            node_method = "package-lock.json (Completo)"
        elif counts["package.json"] > 0:
            node_deps = counts["package.json"]
            node_method = "package.json (Apenas diretas)"

        # Corpus totals
        grand_total_python += python_deps
        grand_total_node += node_deps

        results.append({
            "repo_name": repo_name,
            "python_deps_counted": python_deps,
            "python_file_used": python_method,
            "node_deps_counted": node_deps,
            "node_file_used": node_method,
            "total_repo_deps": python_deps + node_deps,
            "raw_poetry_lock": counts["poetry.lock"],
            "raw_pipfile_lock": counts["Pipfile.lock"],
            "raw_req_txt": counts["requirements.txt"],
            "raw_package_lock": counts["package-lock.json"],
            "raw_package_json": counts["package.json"],
        })

    # Export
    df = pd.DataFrame(results)
    output_filename = "repositories_static_deps_count.csv"
    df.to_csv(output_filename, index=False)

    # Summary
    logger.info("\n" + "=" * 70)
    logger.info(f"TOTAL DE PACOTES PYTHON: {grand_total_python}")
    logger.info(f"TOTAL DE PACOTES NPM: {grand_total_node}")
    logger.info(f"SOMA GLOBAL DE PACOTES AVALIADOS: {grand_total_python + grand_total_node}")
    logger.info("=" * 70)
    logger.info(f"Análise estática finalizada. CSV exportado: {output_filename}")

if __name__ == '__main__':
    main()