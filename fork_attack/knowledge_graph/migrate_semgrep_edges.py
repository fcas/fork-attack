"""One-off migration of the Semgrep edges of an earlier graph to the current schema.

Moves the legacy semgrep_cve and semgrep_cwe edges into semgrep_rules_cves and
semgrep_rules_cwes, re-derives the legacy semgrep_ghsa edges as ghsa_cve and
ghsa_cwe edges, and drops the legacy collections. A fresh load does not need it.
"""
import ast
import logging

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.utils import upsert_edge

logger = logging.getLogger(__name__)

fa = ForkAttackGraph()

cves = fa.db.collection("cves")
cwes = fa.db.collection("cwes")
github_security_advisories = fa.db.collection("github_security_advisories")

semgrep_rules_cves = fa.graph.edge_collection("semgrep_rules_cves")
semgrep_rules_cwes = fa.graph.edge_collection("semgrep_rules_cwes")
ghsa_cve = fa.graph.edge_collection("ghsa_cve")
ghsa_cwe = fa.graph.edge_collection("ghsa_cwe")

# Legacy edge collections replaced by the ones above: `semgrep_cve` and
# `semgrep_cwe` are renamed 1:1 to `semgrep_rules_cves`/`semgrep_rules_cwes`
# (consistent with the `semgrep_rules_commits` naming already in use);
# `semgrep_ghsa` (SEMGREP_RULE -> GHSA) has no direct replacement, its edges
# are instead re-derived as `ghsa_cve`/`ghsa_cwe` off the referenced GHSA
# itself, since a GHSA is not a first-class finding target here.

def migrate_renamed_edge_collection(old_name, new_edge_collection):
    if not fa.db.has_collection(old_name):
        logger.info(f"Coleção legada '{old_name}' não existe, nada a migrar.")
        return 0
    old_collection = fa.db.collection(old_name)
    migrated = 0
    for edge in old_collection.all():
        upsert_edge(new_edge_collection, {
            "_key": edge["_key"],
            "_from": edge["_from"],
            "_to": edge["_to"]
        })
        migrated += 1
    logger.info(f"{migrated} edges migrados de '{old_name}' para '{new_edge_collection.name}'.")
    return migrated


def migrate_semgrep_ghsa():
    old_name = "semgrep_ghsa"
    if not fa.db.has_collection(old_name):
        logger.info(f"Coleção legada '{old_name}' não existe, nada a migrar.")
        return

    old_collection = fa.db.collection(old_name)
    migrated_cve = 0
    migrated_cwe = 0
    for edge in old_collection.all():
        ghsa_key = edge["_to"].split("/")[-1]
        ghsa_doc = github_security_advisories.get(ghsa_key)
        if not ghsa_doc:
            continue

        cve_id = ghsa_doc.get("cve_id")
        if cve_id and cves.has(cve_id):
            upsert_edge(ghsa_cve, {
                "_key": f"{ghsa_key}_{cve_id}",
                "_from": f"{github_security_advisories.name}/{ghsa_key}",
                "_to": f"{cves.name}/{cve_id}"
            })
            migrated_cve += 1

        ghsa_cwes_raw = ghsa_doc.get("cwes")
        if ghsa_cwes_raw:
            try:
                ghsa_cwe_list = ast.literal_eval(ghsa_cwes_raw) if isinstance(ghsa_cwes_raw, str) else ghsa_cwes_raw
            except (ValueError, SyntaxError) as e:
                logger.warning(f"Falha ao parsear cwes de {ghsa_key}: {e}")
                ghsa_cwe_list = []
            for ghsa_cwe_entry in ghsa_cwe_list:
                ghsa_cwe_id = ghsa_cwe_entry.get("cwe_id")
                if ghsa_cwe_id and cwes.has(ghsa_cwe_id):
                    upsert_edge(ghsa_cwe, {
                        "_key": f"{ghsa_key}_{ghsa_cwe_id}",
                        "_from": f"{github_security_advisories.name}/{ghsa_key}",
                        "_to": f"{cwes.name}/{ghsa_cwe_id}"
                    })
                    migrated_cwe += 1

    logger.info(f"{migrated_cve} ghsa_cve e {migrated_cwe} ghsa_cwe edges derivados de '{old_name}'.")


def drop_legacy_collection(name):
    if fa.graph.has_edge_definition(name):
        fa.graph.delete_edge_definition(name, purge=True)
        logger.info(f"Coleção legada de edge '{name}' removida do grafo e apagada.")
    elif fa.db.has_collection(name):
        fa.db.delete_collection(name)
        logger.info(f"Coleção legada '{name}' apagada.")
    else:
        logger.info(f"Coleção legada '{name}' já não existe.")


def run_migration():
    migrate_renamed_edge_collection("semgrep_cve", semgrep_rules_cves)
    migrate_renamed_edge_collection("semgrep_cwe", semgrep_rules_cwes)
    migrate_semgrep_ghsa()

    for legacy in ("semgrep_cve", "semgrep_cwe", "semgrep_ghsa"):
        drop_legacy_collection(legacy)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    run_migration()
