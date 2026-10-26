"""Numbers the article reports from the per-library assessment of the interactive site.

Article, Section "Discussion", paragraph "An illustration: assessing a library
before adopting it": the libraries with confirmed-reachable CVEs, how many of
them belong to a project that is not ready to act on security reports
(inactive, archived, or without private vulnerability reporting or a security
policy), and the two libraries of the illustration. The assessment is the one
the site displays (fork_attack/site.py, assess_libraries() and verdict()), so
the site and the article cannot drift apart.

Usage:
    python -m fork_attack.analyses.library_assessment [--write | --check]
"""
from fork_attack.analyses.expected import handle
from fork_attack.site import assess_libraries

# The two libraries compared in the article's illustration.
EXAMPLES = ("evidentlyai/evidently", "ray-project/ray")


def main():
    libraries = assess_libraries()
    exposed = [lib for lib in libraries if lib["cves"]]
    mitigate = [lib for lib in libraries if lib["verdict"] == "mitigate"]
    by_repo = {lib["repo"]: lib for lib in libraries}
    handle("library_assessment", {
        "libraries": len(libraries),
        "with_reachable_cves": len(exposed),
        "reachable_cve_rows": sum(len(lib["cves"]) for lib in libraries),
        "verdicts": {v: sum(lib["verdict"] == v for lib in libraries) for v in ("lower", "monitor", "mitigate")},
        "mitigate_without_channel": sum(lib["pvr"] is False and lib["security_md"] is False for lib in mitigate),
        "mitigate_inactive_or_archived": sum(lib["status"] != "active" for lib in mitigate),
        "examples": {repo: {"ssc_findings": by_repo[repo]["findings"], "reachable_cves": len(by_repo[repo]["cves"]),
                            "verdict": by_repo[repo]["verdict"]} for repo in EXAMPLES},
    })


if __name__ == "__main__":
    main()
