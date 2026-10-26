# Most frequent ATT&CK techniques reachable from the 214 confirmed-reachable SSC findings (10 of 65)

Supplementary material accompanying the article on security weaknesses and vulnerabilities in open-source AI libraries. This table was moved from the article to keep the text readable; the article refers to it by this file name.

## Most frequent ATT&CK techniques reachable from the 214 confirmed-reachable SSC findings (10 of 65)

| Technique ID | Name | Tactic(s) | Findings | Exploited CWEs | Affected repositories (count) |
|---|---|---|---|---|---|
| T1499 | Endpoint Denial of Service | impact | 34 | CWE-400, CWE-770 | (13) altair, ColossalAI, CompreFace, danswerai, feast, FEDOT, igel, lightwood, minigrad, open-webui, rasa, ray, zipline |
| T1498.001 | Direct Network Flood | impact | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| T1498.002 | Reflection Amplification | impact | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| T1499.001 | OS Exhaustion Flood | impact | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| T1499.002 | Service Exhaustion Flood | impact | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| T1499.003 | Application Exhaustion Flood | impact | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| T1027.006 | HTML Smuggling | stealth | 19 | CWE-59, CWE-94 | (15) aim, CompreFace, cornac, danswerai, evidently, feast, gradio, igel, langflow, lightwood, litellm, NeuroNER, open-webui, ray, rep |
| T1027.009 | Embedded Payloads | stealth | 19 | CWE-59, CWE-94 | (15) aim, CompreFace, cornac, danswerai, evidently, feast, gradio, igel, langflow, lightwood, litellm, NeuroNER, open-webui, ray, rep |
| T1564.009 | Resource Forking | stealth | 19 | CWE-59, CWE-94 | (15) aim, CompreFace, cornac, danswerai, evidently, feast, gradio, igel, langflow, lightwood, litellm, NeuroNER, open-webui, ray, rep |
| T1574.006 | Dynamic Linker Hijacking | stealth, execution | 12 | CWE-20, CWE-200, CWE-285, CWE-829 | (9) ColossalAI, CompreFace, danswerai, DeepPavlov, feast, minigrad, NeuroNER, ray, retro |
