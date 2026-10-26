"""Connection to the study's ArangoDB database and declaration of the CKG schema.

ForkAttackGraph, a singleton, connects to ARANGO_HOST with ARANGO_USERNAME and
ARANGO_PASSWORD and creates, when missing, the database, the named graph, and
every vertex and edge collection the loaders use, with the source and target
collections of each edge. drop_database() deletes the database so that a load
starts from an empty graph (load.py --fresh).
"""
import os

from arango import ArangoClient
from fork_attack.singleton import Singleton

ARANGO_HOST = os.getenv("ARANGO_HOST", "http://localhost:8529")
DB_NAME = "fork-attack-2026"


def drop_database():
    """Drops the study's database so a load starts from an empty graph. The
    loaders only upsert, so without this, nodes and edges left by an earlier
    load (e.g. commits from a previous fork state) would survive a rebuild
    and inflate its counts."""
    sys_db = ArangoClient(hosts=ARANGO_HOST).db(
        "_system", username=os.getenv("ARANGO_USERNAME"), password=os.getenv("ARANGO_PASSWORD")
    )
    if sys_db.has_database(DB_NAME):
        sys_db.delete_database(DB_NAME)


class ForkAttackGraph(metaclass=Singleton):
    collections = [
        "commits",
        "codeql_rules",
        "cwes",
        "cves",
        "cpes",
        "capecs",
        "attack_techniques",
        "dependencies",
        "github_security_advisories",
        "owasp",
        "repositories",
        "semgrep_rules",
        "semgrep_sast_rules"
    ]

    edge_collections = [
        "repositories_commits",
        "codeql_rules_commits",
        "cwe_commits",
        "cve_cwe",
        "cve_cpe",
        "cwe_capec",
        "capec_capec",
        "capec_attack",
        "semgrep_rules_cwes",
        "semgrep_rules_cves",
        "semgrep_rules_owasp",
        "ghsa_cwe",
        "ghsa_cve",
        "gh_security_advisory",
        "repositories_dependencies",
        "cwe_pillars",
        "cwe_categories",
        "cwe_classes",
        "cwe_variants",
        "cwe_bases",
        "cwe_views",
        "cwe_composites",
        "cwe_chains",
        "semgrep_rules_commits",
        "semgrep_sast_rules_commits",
        "semgrep_sast_rules_cwes"
    ]

    def __init__(self):
        self.client = ArangoClient(hosts=ARANGO_HOST)
        self.sys_db = self.client.db(
            "_system", username=os.getenv("ARANGO_USERNAME"),
            password=os.getenv("ARANGO_PASSWORD")
        )
        self.db_name = DB_NAME
        self.graph_name = "cwe_cve_cpe"

        self.create_db()
        self.create_graph()
        self.create_collections()
        self.create_edge_collections()

    def create_db(self):
        if not self.sys_db.has_database(self.db_name):
            self.sys_db.create_database(self.db_name)

        self.db = self.client.db(
            self.db_name, username=os.getenv("ARANGO_USERNAME"),
            password=os.getenv("ARANGO_PASSWORD")
        )

    def create_graph(self):
        if self.db.has_graph(self.graph_name):
            self.graph = self.db.graph(self.graph_name)
        else:
            self.graph = self.db.create_graph(name=self.graph_name)

    def create_collections(self):
        for collection in self.collections:
            if not self.db.has_collection(collection):
                self.db.create_collection(collection)

    def create_edge_collections(self):
        for edge_collection in self.edge_collections:
            if not self.graph.has_edge_definition(edge_collection):
                if edge_collection == "repositories_commits":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["repositories"],
                        to_vertex_collections=["commits"]
                    )
                elif edge_collection == "codeql_rules_commits":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["codeql_rules"],
                        to_vertex_collections=["commits"]
                    )
                elif edge_collection == "semgrep_rules_commits":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_rules"],
                        to_vertex_collections=["commits"]
                    )
                elif edge_collection == "cwe_commits":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["commits"]
                    )
                elif edge_collection == "cve_cwe":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cves"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cve_cpe":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cves"],
                        to_vertex_collections=["cpes"]
                    )
                elif edge_collection == "cwe_capec":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["capecs"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "capec_capec":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["capecs"],
                        to_vertex_collections=["capecs"]
                    )
                elif edge_collection == "capec_attack":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["capecs"],
                        to_vertex_collections=["attack_techniques"]
                    )
                elif edge_collection == "semgrep_rules_cwes":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_rules"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "semgrep_rules_cves":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_rules"],
                        to_vertex_collections=["cves"]
                    )
                elif edge_collection == "semgrep_rules_owasp":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_rules"],
                        to_vertex_collections=["owasp"]
                    )
                elif edge_collection == "semgrep_sast_rules_commits":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_sast_rules"],
                        to_vertex_collections=["commits"]
                    )
                elif edge_collection == "semgrep_sast_rules_cwes":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["semgrep_sast_rules"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "ghsa_cwe":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["github_security_advisories"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "ghsa_cve":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["github_security_advisories"],
                        to_vertex_collections=["cves"]
                    )
                elif edge_collection == "gh_security_advisory":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["dependencies"],
                        to_vertex_collections=["github_security_advisories"]
                    )
                elif edge_collection == "repositories_dependencies":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["repositories"],
                        to_vertex_collections=["dependencies"]
                    )
                elif edge_collection == "cwe_pillars":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_categories":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_classes":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_variants":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_bases":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_views":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_composites":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
                elif edge_collection == "cwe_chains":
                    self.graph.create_edge_definition(
                        edge_collection=edge_collection,
                        from_vertex_collections=["cwes"],
                        to_vertex_collections=["cwes"]
                    )
