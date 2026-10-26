# Cybersecurity knowledge graph schema

Supplementary material accompanying the article on security weaknesses and vulnerabilities in open-source AI libraries. This table was moved from the article to keep the text readable; the article refers to it by this file name.

## Cybersecurity knowledge graph schema

Cybersecurity knowledge graph dataset schema. Parenthesized counts for cwes and cves give the number of documents directly tagged by ≥1 tool's sources field (i.e., uniquely identified weaknesses/vulnerabilities); the remaining 699 cwes documents are MITRE-hierarchy ancestors (Pillar/Category/Class/Base/Variant/View/Composite/Chain) pulled in for context but never themselves directly reported by CodeQL, Dependabot, or Semgrep.

| Collection | Type | Count | Collection | Type | Count | Collection | Type | Count |
|---|---|---|---|---|---|---|---|---|
| attack_techniques | Document | 159 | cwe_chains | Edge | 3 | github_security_advisories | Document | 1,094 |
| capec_attack | Edge | 207 | cwe_classes | Edge | 265 | repositories | Document | 273 |
| capec_capec | Edge | 547 | cwe_commits | Edge | 2,862 | repositories_commits | Edge | 235 |
| capecs | Document | 436 | cwe_composites | Edge | 4 | repositories_dependencies | Edge | 536 |
| codeql_rules | Document | 30 | cwe_pillars | Edge | 50 | codeql_rules_commits | Edge | 642 |
| commits | Document | 235 | cwe_variants | Edge | 192 | semgrep_rules_cves | Edge | 2,808 |
| cpes | Document | 317 | cwe_views | Edge | 306 | semgrep_rules_cwes | Edge | 3,507 |
| cve_cpe | Edge | 2,047 | cwes | Document | 914 (215) | semgrep_rules | Document | 2,900 |
| cve_cwe | Edge | 1,039 | dependencies | Document | 136 | semgrep_rules_commits | Edge | 2,900 |
| cves | Document | 1,103 (1,103) | gh_security_advisory | Edge | 1,464 | semgrep_rules_owasp | Edge | 5,726 |
| cwe_bases | Edge | 523 | ghsa_cve | Edge | 1,035 | semgrep_sast_rules | Document | 423 |
| cwe_capec | Edge | 1,054 | ghsa_cwe | Edge | 30 | semgrep_sast_rules_commits | Edge | 423 |
| cwe_categories | Edge | 1,407 | owasp | Document | 26 | semgrep_sast_rules_cwes | Edge | 402 |
|  |  |  |  |  |  | Total documents | - | 8,046 |
|  |  |  |  |  |  | Total edges | - | 30,214 |
