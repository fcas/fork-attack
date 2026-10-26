"""Loads the knowledge graph from the files produced by the raw-data pipeline.

The inputs are written by scan.py (estige, reachability, analysis, scrap, and
time_machine) and by knowledge_extraction's nvd_cpe.py, capec.py, and
attack.py (data/<date>/{nvd_cpes,capec,attack}.json); this script only reads
them and fetches nothing.

Load order matters:
    1. repositories: the 273-repository corpus, which depends on nothing.
    2. dependabot, codeql: the CVEs, CWEs, and GitHub advisories of this
       study's own scans.
    3. cwe_levels: the MITRE CWE hierarchy and the repository and library
       associations, on top of the CWEs and CVEs of step 2.
    4. semgrep, semgrep_sast: independent detection sources, which create any
       CVE, CWE, or advisory that Dependabot and CodeQL did not report.
    5. cpe, cve_metadata: the NVD data of the CVEs loaded so far.
    6. capec: the CAPEC patterns that exploit the CWEs found.
    7. attack: the ATT&CK techniques that a pattern of step 6 maps to, so it
       must run after capec.
    Finally, backfill_orphan_types() assigns a type to any CWE left without one.

Usage:
    python -m fork_attack.knowledge_graph.load [--fresh]

    --fresh drops the database first, so the graph holds only this load.
"""
import sys

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph, drop_database

# Every graph_* module opens the database at import time, so --fresh has to
# drop it before they are imported, not inside __main__.
if __name__ == '__main__' and "--fresh" in sys.argv:
    drop_database()

from fork_attack.knowledge_graph.graph_repositories import load_repositories_data
from fork_attack.knowledge_graph.graph_dependabot import load_dependabot_data
from fork_attack.knowledge_graph.graph_codeql import load_codeql_data
from fork_attack.knowledge_graph.graph_cwe_levels import load_cwe_data, backfill_orphan_types
from fork_attack.knowledge_graph.graph_semgrep import load_semgrep_data
from fork_attack.knowledge_graph.graph_semgrep_sast import load_semgrep_sast_data
from fork_attack.knowledge_graph.graph_cpe import load_cpe_data
from fork_attack.knowledge_graph.graph_cve_metadata import load_cve_metadata
from fork_attack.knowledge_graph.graph_capec import load_capec_data
from fork_attack.knowledge_graph.graph_attack import load_attack_data


if __name__ == '__main__':
    fa = ForkAttackGraph()
    load_repositories_data()
    load_dependabot_data()
    load_codeql_data()
    load_cwe_data()
    load_semgrep_data()
    load_semgrep_sast_data()
    load_cpe_data()
    load_cve_metadata()
    load_capec_data()
    load_attack_data()
    # Sources loaded after load_cwe_data() (semgrep, capec, attack) can each
    # create their own bare CWE placeholder if they reference one dependabot/
    # codeql/scrap didn't already surface; load_cwe_data()'s own backfill
    # pass ran before any of those existed, so it must run again here to
    # catch orphans introduced downstream of it.
    backfill_orphan_types()
    fa.client.close()