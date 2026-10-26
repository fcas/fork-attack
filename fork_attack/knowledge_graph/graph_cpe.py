"""Loads the NVD CPEs into the CKG (cpes, cve_cpe).

Reads data/<date>/nvd_cpes.json and links each CVE already in the graph to the
CPEs of the products it affects. CPE strings are sanitized into valid ArangoDB
keys, and the original string is kept in `criteria`.
"""
import logging
import json
import re

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.utils import upsert_edge, extraction_date

logger = logging.getLogger(__name__)

fa = ForkAttackGraph()

cves = fa.db.collection("cves")
cpes = fa.db.collection("cpes")
cve_cpe = fa.graph.edge_collection("cve_cpe")

# Characters allowed in an ArangoDB document key:
# https://docs.arangodb.com/stable/concepts/data-structure/documents/#document-keys
_INVALID_KEY_CHARS = re.compile(r"[^A-Za-z0-9_\-:.@()+,=;$!*']")


def sanitize_key(criteria):
    """Turns a CPE 2.3 string into a valid ArangoDB document key.

    CPE strings can contain characters that a document key does not allow
    (e.g., "/" in "erlang/otp", or the escape "\\&" in "storage_node\\&_hci").
    Every such character is replaced by "_"; the original string is kept in the
    node's `criteria` field.
    """
    return _INVALID_KEY_CHARS.sub("_", criteria)


def load_cpe_data():
    input_file = f"data/{extraction_date()}/nvd_cpes.json"
    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    except FileNotFoundError:
        logger.error(f"Arquivo {input_file} não encontrado.")
        return

    logger.info(f"Processando CPEs de {len(entries)} CVEs...")

    for entry in entries:
        try:
            cve_id = entry.get("cve_id")
            if not cve_id or not cves.has(cve_id):
                logger.warning(f"CVE {cve_id} não encontrado na coleção 'cves'; pulando.")
                continue

            for cpe in entry.get("cpes", []):
                criteria = cpe.get("criteria")
                if not criteria:
                    continue

                key = sanitize_key(criteria)

                if not cpes.has(key):
                    cpes.insert({"_key": key, **cpe})

                upsert_edge(cve_cpe, {
                    "_key": f"{cve_id}_{key}",
                    "_from": f"{cves.name}/{cve_id}",
                    "_to": f"{cpes.name}/{key}"
                })

        except Exception as e:
            logger.exception(f"Erro ao processar CPEs do CVE {entry.get('cve_id')}: {e}")
            pass


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    load_cpe_data()
