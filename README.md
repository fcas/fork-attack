# fork-attack: Vulnerabilities and Organizational Readiness in the AI Software Supply Chain

![fork-attack logo](resources/logo.jpeg)

Code, data, and supplementary material for the study of 273 open-source Python AI libraries. The study forks every library, runs CodeQL, Dependabot, and Semgrep on the forks, integrates the findings with CWE, CVE, CPE, CAPEC, ATT&CK, CVSS, and EPSS in a cybersecurity knowledge graph (CKG), qualifies which dependency vulnerabilities are reachable, notifies the maintainers of the affected projects, and tests propositions derived from Complexity Theory, the TOE framework, and absorptive capacity.

**Interactive site:** https://fcas.github.io/fork-attack/ (also available offline as the single file `explorer.html`).

### About the name

The name is a provocation about the exposure of the software supply chain itself. Forking, the standard GitHub mechanism for working on a copy of a public repository, gives anyone the code of a library to analyze, and a weakness in a widely shared library reaches every project and organization that builds on it. The study's purpose is exclusively defensive: no exploitation, intrusion, or unauthorized access was attempted against any project, and the maintainers of 202 of the 216 projects with findings were notified through each project's own channels.

---
## Reproducing the results (Docker)

`docker-compose.yml` has two modes, selected by the `MODE` variable.

### `MODE=ckg` (default): rebuild the graph from the frozen dataset

Rebuilds the CKG from the frozen extraction in `data/2026-08-16`, checks it against the article's numbers, and renders the graph figures into `out/`. It needs no credentials and no network access.

```bash
docker compose up --build --abort-on-container-exit --exit-code-from ckg
```

The command exits with code 0 only if every collection and derived number matches `data/2026-08-16/expected_counts.json` and every recomputed analysis matches `expected_analyses.json`. While the `arangodb` service is running, the graph can be browsed at http://localhost:8530 (user `root`, password `openSesame`, or `ARANGO_PASSWORD`).

What makes the graph identical on any machine:

1. **Frozen inputs.** Every loader reads only `data/2026-08-16`; the type of CWEs absent from that snapshot comes from `cwe_type_overrides.csv`, without access to `cwe.mitre.org`.
2. **Recorded filtering decisions.** The decisions of the provenance filter (does the finding's file still exist in the fork?) are recorded in `provenance.json`, with each fork's commit at the extraction date. Without `FORKS_DIR`, the rebuild uses this manifest instead of local clones, which may have changed.
3. **Normalized identifiers.** Repository names are compared without the owner prefix (the anonymized and the original dataset produce the same graph), and package names follow PEP 503 (`Jinja2` and `jinja2` become one node).
4. **Clean, ordered load.** `load --fresh` empties the database before loading, so nothing from an earlier load remains in the graph.
5. **Automatic verification.** `verify` compares the size of each collection and the derived numbers used in the article with `expected_counts.json`. `analyses.reachability_tests` (association tests with effect sizes), `analyses.cascade` (how many repositories each CVE and each vulnerable package reach), `analyses.centrality` (proposition C3), `analyses.maintainer_behavior` (proposition P5, on the Dependabot pull requests collected in `data/2026-10-23`), and `analyses.library_assessment` (the per-library verdicts of the site that the article reports) recompute the article's analyses and compare them with `expected_analyses.json`. Any difference fails the run.
6. **Pinned environment.** ArangoDB 3.12.5.2 and the Python image are pinned by digest, and the Python packages by `requirements.lock.txt`.

### `MODE=pipeline`: re-run the whole study under your own GitHub account

Forks the 273 repositories to `GITHUB_OWNER`, configures and runs CodeQL, Dependabot, and Semgrep on the forks, collects the findings into `data/<today>` (or `EXTRACTION_DATE`), downloads the NVD, CAPEC, and ATT&CK data, and loads the graph. Since alerts change over time, the numbers will differ from the article's; the new run's `expected_counts.json` and `provenance.json` are written at the end, so that it can later be rebuilt with `MODE=ckg EXTRACTION_DATE=<date>`.

```bash
MODE=pipeline DATA_ACCESS=rw \
GITHUB_OWNER=<your-user> GITHUB_TOKEN=<token with repo and workflow scopes> \
SEMGREP_TOKEN=<token> SEMGREP_DEPLOYMENT_SLUG=<deployment> \
docker compose up --build --abort-on-container-exit --exit-code-from ckg
```

`GITHUB_OWNER` can also be fixed in the image (`docker compose build --build-arg GITHUB_OWNER=<your-user>`); the token never goes into the image and is passed only at run time.

### Browsing the site

The interactive site (`index.html`, `site/`) and its single-file version (`explorer.html`) are served by the `site` service, which needs neither the graph nor credentials:

```bash
docker compose --profile site up site
```

Then open http://localhost:8080 (or `/explorer.html`; port set by `SITE_PORT`). The service only starts when its profile is named, so the commands above are unaffected.

### Running without Docker

Requires Python 3.10+ with Poetry (`poetry install`), an ArangoDB instance (`ARANGO_HOST`, `ARANGO_USERNAME`, `ARANGO_PASSWORD`), and, for the pipeline, the environment variables `GITHUB_TOKEN`, `GITHUB_OWNER`, `FORKS_DIR` (where the forks are cloned), `SEMGREP_TOKEN`, and `SEMGREP_DEPLOYMENT_SLUG`. None of them is committed to the repository. `docker/entrypoint.sh` lists, in order, the commands each mode runs.

---
## Repository layout

| Path | Contents |
|---|---|
| `data/2026-08-16/` | Frozen extraction behind the CKG (CodeQL, Dependabot, and Semgrep findings, CWE/CVE definitions, NVD, CAPEC, and ATT&CK data), with `provenance.json`, `expected_counts.json`, and `expected_analyses.json` |
| `data/2026-08-24/` | GitHub Secret Scanning alerts (hard-coded credentials) |
| `data/2026-10-22/`, `data/2026-10-23/` | Repository popularity and activity, open issues and pull requests, Dependabot pull requests, and the dataset of the TOE tests |
| `fork_attack/` | Source code (see below) |
| `queries/` | AQL queries behind the reachability analyses of the article |
| `supplementary/` | Supplementary material referenced by the article (see below) |
| `index.html`, `site/`, `explorer.html` | Interactive site: corpus, CWE hierarchy, reachability (with the exposure window of reachable CVEs), statistical tests, a per-library assessment (reachable CVEs and governance signals, with a verdict), dependencies between the corpus libraries with a cascade simulator, CKG explorer, disclosure census and campaign timeline, disclosure readiness by segment, a guide to reading findings with a single-finding report generator, and the data and ethics notes. A switch restricts the views to findings in shipped library code and confirmed-reachable dependencies. `explorer.html` is the same site in a single self-contained file. Data built by `python -m fork_attack.site` (`--ckg`, `--assess`, and `--findings` read the ArangoDB graph; `--standalone` builds `explorer.html`) |
| `.github/` | Dependabot and CodeQL configuration applied to every fork |
| `docker/`, `Dockerfile`, `docker-compose.yml` | Reproducibility package |

### Supplementary material (`supplementary/`)

- `cwe_tables.md`: Supplementary Tables S1–S5 (the 25 most frequent CWE Categories, Classes, Bases, and Variants, and the CWE Views).
- `cwe_levels.md`, `cwe_families.md`, `cwe_libraries.md`: CWE abstraction levels, the most frequent CWEs grouped by weakness family, and the libraries most associated with each CWE level.
- `ckg_schema.md`: schema of the knowledge graph.
- `corpus.md`: per-repository metrics of the 273 repositories.
- `reachable_cves_by_repository.md`, `reachable_capec.md`, `reachable_attack.md`, `owasp_reachable.md`, `epss_reachable.md`, `epss_top10.md`: detailed tables of the reachability analysis.
- `hardcoded_secrets.md`: breakdown of the hard-coded secret findings by rule.

### Source code (`fork_attack/`)

**Raw-data pipeline**, orchestrated by `scan.py` (run from inside `fork_attack/`):

- `estige.py`: forks every repository listed in `settings.py`, configures Dependabot, CodeQL, and Semgrep on each fork, and collects their findings into `data/<date>/`.
- `knowledge_extraction/reachability.py`: fetches the Semgrep Supply Chain and Semgrep Code findings through the Semgrep API.
- `analysis.py`: summarizes the CodeQL and Dependabot findings by severity and by CWE/CVE.
- `knowledge_extraction/scrap.py`: retrieves each CWE's relations (ChildOf, MemberOf, etc.) from MITRE.
- `time_machine.py`: links each CWE and CVE to the libraries and repositories that triggered it.
- `trigger_scans.py`, `wait_for_scans.py`, `sync_forks.py`: trigger and monitor the scans across the forks, and synchronize each fork with its upstream repository.
- `knowledge_extraction/` also collects NVD/CPE (`nvd_cpe.py`), CAPEC (`capec.py`), ATT&CK (`attack.py`), Secret Scanning alerts (`secret_scanning.py`), and Dependabot pull requests (`dependabot_prs.py`).

**Knowledge graph** (`knowledge_graph/`, ArangoDB):

- `load.py`: loads every collection from the files above, in dependency order (`--fresh` empties the database first).
- `graph_repositories.py`, `graph_dependabot.py`, `graph_codeql.py`, `graph_semgrep.py`, `graph_semgrep_sast.py`, `graph_cwe_levels.py`, `graph_cpe.py`, `graph_cve_metadata.py`, `graph_capec.py`, `graph_attack.py`: one loader per source.
- `verify.py`: checks the loaded graph against `expected_counts.json`.

**Analyses** (`analyses/`; `--check` compares with the frozen values, `--write` freezes new ones):

- `reachability_tests.py`: association tests between reachability and severity, EPSS, attack vector, and CVE age, with effect sizes.
- `cascade.py`: how far a single vulnerability spreads across the corpus.
- `complexity.py`, `centrality.py`: tests of the Complexity Theory propositions C1–C3.
- `maintainer_behavior.py`: test of proposition P5 on Dependabot pull requests.
- `library_assessment.py`: the numbers the article reports from the site's per-library assessment.
- `toe_analysis.py` (in `fork_attack/`): tests of the TOE propositions on the adoption of disclosure practices and the response to notifications.

**Disclosure and site:**

- `security_issues.py`: prepares the notification of each project with findings through its own channel (private vulnerability reporting, public issue, or the channel named in its security policy) and keeps a record of each notification. These records link to the notifications on GitHub and would identify the reporting account, so they are kept outside version control during double-blind review; the article and the site report them only in aggregate. Projects that asked not to be contacted again are listed outside version control and are never notified.
- `site.py`, `supply_chain.py`, `popularity.py`, `corpus_table.py`, `cwe_tables.py`: data for the site and the supplementary tables.
- `visualization/`: renders the graph figures of the article.
