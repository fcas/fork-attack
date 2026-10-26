"""Prints the number of documents in every vertex and edge collection of the CKG.

Usage:
    python -m fork_attack.collection_counts
"""
import os

from arango import ArangoClient

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph


def main():
    graph = ForkAttackGraph()
    db = graph.db

    all_collections = graph.collections + graph.edge_collections

    print(f"{'Collection':<35} {'Type':<10} {'Count':>10}")
    print("-" * 57)

    for name in sorted(all_collections):
        col_type = "edge" if name in graph.edge_collections else "vertex"
        count = db.collection(name).count()
        print(f"{name:<35} {col_type:<10} {count:>10,}")


if __name__ == "__main__":
    main()
