# Reproducible environment for rebuilding the cybersecurity knowledge graph
# (CKG) from the frozen extraction in data/2026-08-16. Base image pinned by
# digest; Python packages pinned by requirements.lock.txt (pip freeze of the
# environment that produced the article's numbers).
FROM python:3.13.11-slim@sha256:2b9c9803c6a287cafa0a8c917211dddd23dcd2016f049690ee5219f5d3f1636e

# graphviz: `dot` binary used by render_example_subgraph.py
# git: cloning the forks in MODE=pipeline
RUN apt-get update \
    && apt-get install -y --no-install-recommends graphviz git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.lock.txt

COPY fork_attack ./fork_attack
# AQL queries read at run time (library assessment)
COPY queries ./queries
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh

# GitHub user or organization that will own the forks when re-running the
# whole study (MODE=pipeline); unused when only rebuilding the graph from the
# dataset (MODE=ckg, the default). Set at build time
# (--build-arg GITHUB_OWNER=<user>) or at run time (-e GITHUB_OWNER=<user>).
# The token is never baked into the image: pass GITHUB_TOKEN at run time.
ARG GITHUB_OWNER=
ENV GITHUB_OWNER=${GITHUB_OWNER} \
    MODE=ckg

# FORKS_DIR is deliberately left unset: has_provenance() then reads the
# frozen data/<date>/provenance.json instead of local clones, whose HEAD may
# have moved since the extraction.
ENV PYTHONPATH=/app \
    PYTHONHASHSEED=0 \
    MPLBACKEND=Agg

ENTRYPOINT ["entrypoint.sh"]
