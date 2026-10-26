"""Runs the raw-data pipeline of the study, stage by stage.

estige.py (forks and CodeQL/Dependabot alerts), reachability.py (Semgrep Supply
Chain and Code findings), analysis.py (summaries by severity), scrap.py (CWE
relations from MITRE), and time_machine.py (CWEs and CVEs mapped to
repositories and libraries). docker/entrypoint.sh (MODE=pipeline) then fetches
the NVD, CAPEC, and ATT&CK data and loads the graph.

Usage:
    cd fork_attack && python scan.py
"""
import typer
from estige import main as estige_run
from fork_attack.knowledge_extraction.reachability import fetch_and_save_findings, fetch_and_save_sast_findings
from analysis import main as analysis_run
from fork_attack.knowledge_extraction.scrap import main as scrap_run
from time_machine import main as time_machine_run


def main():
    # Forks the repositories of settings.py, configures CodeQL, Dependabot, and
    # Semgrep on each fork, and stores the CodeQL and Dependabot alerts in data/.
    estige_run()
    # Semgrep's findings come from Semgrep's own API, not from GitHub's alerts,
    # so they are fetched explicitly here; the later stages must only run once
    # all three sources (Dependabot, CodeQL, Semgrep) are collected for the
    # same date.
    fetch_and_save_findings()
    # Semgrep Code's SAST findings, used for the hard-coded credentials
    # (article, Section "Exposed Credentials"), come from the same API.
    fetch_and_save_sast_findings()
    # Summarizes the raw alerts by severity into the CWE and CVE lists
    # (code_analysis_cwe_*.csv, dependabot_cve_*.csv) that scrap.py reads.
    analysis_run()
    # Retrieves the relations of each listed CWE (ChildOf, ParentOf, etc.)
    # from cwe.mitre.org.
    scrap_run()
    # Maps each CWE and CVE relation back to the repositories and libraries
    # that triggered it.
    time_machine_run()


if __name__ == "__main__":
    typer.run(main)
