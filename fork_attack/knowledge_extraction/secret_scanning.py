"""Enables GitHub Secret Scanning on every fork and collects its alerts.

For each repository in the CKG, enables Secret Scanning on the fork owned by
GITHUB_OWNER when it is not yet enabled (it is free for public repositories)
and downloads the fork's alerts. Only alert metadata is kept (secret type,
state, resolution, validity, whether it was publicly leaked, dates, and URL),
never the secret itself. Writes data/<date>/secret_scanning_alerts.json and
secret_scanning_alerts_report.csv (enablement status and alert count per
repository).

Usage:
    GITHUB_TOKEN=... GITHUB_OWNER=... python -m fork_attack.knowledge_extraction.secret_scanning
"""
import os
import csv
import requests
import json
import logging

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.utils import DATA_DIR, extraction_date

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

OWNER = os.environ.get("GITHUB_OWNER")


def get_repo_names():
    """Returns the names of the repositories already in the knowledge graph (`repositories` collection)."""
    fa = ForkAttackGraph()
    repositories = fa.db.collection("repositories")
    return [doc["_key"] for doc in repositories.all()]


def ensure_secret_scanning_enabled(repo_name, headers):
    """Enables Secret Scanning on the fork before its alerts are read.

    Reads the current setting first, to tell "already enabled" from "just
    enabled", and sends the PATCH only when needed. Public repositories get
    Secret Scanning at no cost, without a GitHub Advanced Security license.

    Returns (enable_status, note), where enable_status is "already-enabled",
    "enabled", or "error".
    """
    url = f"https://api.github.com/repos/{OWNER}/{repo_name}"

    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        current_status = (
            response.json()
            .get("security_and_analysis", {})
            .get("secret_scanning", {})
            .get("status")
        )

        if current_status == "enabled":
            return "already-enabled", "ok"

        patch_response = requests.patch(
            url,
            headers=headers,
            json={"security_and_analysis": {"secret_scanning": {"status": "enabled"}}},
        )
        patch_response.raise_for_status()
        new_status = (
            patch_response.json()
            .get("security_and_analysis", {})
            .get("secret_scanning", {})
            .get("status")
        )
        if new_status == "enabled":
            return "enabled", "ok"
        return "error", f"unexpected status after PATCH: {new_status}"

    except requests.exceptions.HTTPError as e:
        detail = e.response.text if e.response is not None else str(e)
        return "error", detail
    except Exception as e:
        return "error", str(e)


def _extract_alert(alert, repo_name):
    return {
        "repo_name": repo_name,
        "number": alert.get("number"),
        "secret_type": alert.get("secret_type"),
        "secret_type_display_name": alert.get("secret_type_display_name"),
        "state": alert.get("state"),
        "resolution": alert.get("resolution"),
        "publicly_leaked": alert.get("publicly_leaked"),
        "validity": alert.get("validity"),
        "created_at": alert.get("created_at"),
        "updated_at": alert.get("updated_at"),
        "html_url": alert.get("html_url"),
    }


def _fetch_repo_alerts(repo_name, headers, state):
    url = f"https://api.github.com/repos/{OWNER}/{repo_name}/secret-scanning/alerts"
    params = {"state": state, "per_page": 100}
    alerts = []

    while url:
        response = requests.get(url, headers=headers, params=params)

        if response.status_code == 404:
            # Secret Scanning genuinely unavailable for this repo (e.g. an
            # organization-level policy override), not just "no alerts yet".
            logger.warning(f"{repo_name}: Secret Scanning indisponível (404).")
            return alerts, "unavailable (404)"

        response.raise_for_status()

        alerts.extend(_extract_alert(alert, repo_name) for alert in response.json())

        url = response.links.get("next", {}).get("url")
        params = None  # `next` URL already carries all query params

    return alerts, "ok"


def fetch_and_save_secret_scanning_alerts(output_dir=None, token=None, state="open"):
    """Collects the Secret Scanning alerts of every repository in the graph.

    For each repository, (1) enables GitHub's Secret Scanning on the fork
    (https://docs.github.com/en/rest/secret-scanning) and (2) reads its alerts
    through `GET /repos/{owner}/{repo}/secret-scanning/alerts`. Unlike Semgrep
    SAST, this endpoint assigns no severity; instead, each alert carries
    `publicly_leaked` and `validity`, from GitHub's own check against the
    service that issued the credential.

    Writes two files to `output_dir` (default: data/<date>/):
    - secret_scanning_alerts_report.csv: one row per repository
      (repo, enable_status, alert_count, secret_types, note);
    - secret_scanning_alerts.json: one record per alert, with the extracted
      fields (never the secret itself).
    """
    if output_dir is None:
        output_dir = f"{DATA_DIR}/{extraction_date()}"

    if token is None:
        token = os.getenv("GITHUB_TOKEN")
    if not OWNER:
        logger.error("GITHUB_OWNER não definida; não é possível montar a URL da API.")
        return
    if not token:
        logger.error("GITHUB_TOKEN não definida; não é possível autenticar na API.")
        return

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    repo_names = get_repo_names()

    if not repo_names:
        logger.error("Nenhum repositório encontrado na coleção 'repositories'. Nada a fazer.")
        return

    logger.info(f"Iniciando habilitação + coleta de Secret Scanning para {len(repo_names)} repositórios...")

    all_alerts = []
    report_rows = []

    for i, repo_name in enumerate(repo_names, start=1):
        enable_status, enable_note = ensure_secret_scanning_enabled(repo_name, headers)

        if enable_status == "error":
            report_rows.append({
                "repo": repo_name,
                "enable_status": enable_status,
                "alert_count": 0,
                "secret_types": "",
                "note": enable_note,
            })
            logger.error(f"[{i}/{len(repo_names)}] {repo_name}: falha ao habilitar Secret Scanning: {enable_note}")
            continue

        repo_alerts, fetch_note = _fetch_repo_alerts(repo_name, headers, state)
        all_alerts.extend(repo_alerts)

        type_counts = {}
        for alert in repo_alerts:
            secret_type = alert["secret_type_display_name"] or alert["secret_type"]
            type_counts[secret_type] = type_counts.get(secret_type, 0) + 1
        secret_types_str = "; ".join(f"{t} ({c})" for t, c in type_counts.items())

        report_rows.append({
            "repo": repo_name,
            "enable_status": enable_status,
            "alert_count": len(repo_alerts),
            "secret_types": secret_types_str,
            "note": fetch_note,
        })

        logger.info(
            f"[{i}/{len(repo_names)}] {repo_name}: {enable_status}, {len(repo_alerts)} alert(s). "
            f"Total acumulado: {len(all_alerts)}"
        )

    os.makedirs(output_dir, exist_ok=True)

    json_path = os.path.join(output_dir, "secret_scanning_alerts.json")
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(all_alerts, f, ensure_ascii=False, indent=4)
    logger.info(f"Arquivo '{json_path}' salvo com sucesso ({len(all_alerts)} alerta(s)).")

    csv_path = os.path.join(output_dir, "secret_scanning_alerts_report.csv")
    with open(csv_path, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=["repo", "enable_status", "alert_count", "secret_types", "note"])
        writer.writeheader()
        writer.writerows(report_rows)
    logger.info(f"Arquivo '{csv_path}' salvo com sucesso ({len(report_rows)} repositório(s)).")


if __name__ == "__main__":
    fetch_and_save_secret_scanning_alerts()
