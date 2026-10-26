#!/bin/sh
# MODE=ckg (default): rebuilds the cybersecurity knowledge graph from the
#   frozen dataset in data/$EXTRACTION_DATE, checks it and the article's
#   statistical, cascade, and library-assessment analyses against the frozen numbers
#   (expected_counts.json, expected_analyses.json) and renders the graph
#   figures into out/.
#   Needs no credentials and no network.
#
# MODE=pipeline: re-runs the whole study from scratch under your own GitHub
#   account -- forks the 273 repositories to GITHUB_OWNER, configures and runs
#   CodeQL/Dependabot/Semgrep on the forks, collects the findings into
#   data/$EXTRACTION_DATE (today by default), fetches NVD/CAPEC/ATT&CK data and
#   loads the graph. Findings change over time, so its numbers will differ
#   from the article's; expected_counts.json is written for the new run.
set -eu

render_figures() {
    mkdir -p out
    python -m fork_attack.visualization.render_full_graph out/ckg_full_graph.png
    python -m fork_attack.visualization.render_example_subgraph out/ckg_example_mlflow
}

case "${MODE:-ckg}" in
    ckg)
        python -m fork_attack.knowledge_graph.load --fresh
        python -m fork_attack.knowledge_graph.verify
        python -m fork_attack.analyses.reachability_tests --check
        python -m fork_attack.analyses.cascade --check
        python -m fork_attack.analyses.centrality --check
        python -m fork_attack.analyses.maintainer_behavior --check
        python -m fork_attack.analyses.library_assessment --check
        render_figures
        ;;
    pipeline)
        : "${GITHUB_OWNER:?set GITHUB_OWNER to the GitHub user or organization that will own the forks}"
        : "${GITHUB_TOKEN:?set GITHUB_TOKEN to a token of GITHUB_OWNER with repo and workflow scopes}"
        : "${SEMGREP_TOKEN:?set SEMGREP_TOKEN (Semgrep API token)}"
        : "${SEMGREP_DEPLOYMENT_SLUG:?set SEMGREP_DEPLOYMENT_SLUG (Semgrep deployment of GITHUB_OWNER)}"
        export EXTRACTION_DATE="${EXTRACTION_DATE:-$(date +%F)}"
        export FORKS_DIR="${FORKS_DIR:-/app/forks}"
        # Records every provenance decision, so this run can later be rebuilt
        # with MODE=ckg without the clones.
        export PROVENANCE_RECORD=1
        mkdir -p "data/$EXTRACTION_DATE" "$FORKS_DIR"
        # scan.py and its stages use bare imports and ../data paths, so they
        # run from inside the package directory.
        (cd fork_attack && python scan.py)
        python -m fork_attack.knowledge_extraction.nvd_cpe
        python -m fork_attack.knowledge_extraction.capec
        python -m fork_attack.knowledge_extraction.attack
        python -m fork_attack.knowledge_graph.load --fresh
        python -m fork_attack.knowledge_graph.verify --write
        python -m fork_attack.analyses.reachability_tests --write
        python -m fork_attack.analyses.cascade --write
        # centrality, maintainer_behavior, and library_assessment also read the October 2026
        # collections of repository metadata and Dependabot pull requests,
        # which this mode does not regenerate, so they are not re-frozen here.
        render_figures
        ;;
    *)
        echo "unknown MODE '${MODE}': use ckg or pipeline" >&2
        exit 2
        ;;
esac
