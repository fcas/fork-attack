# Most frequent CAPEC attack patterns exploiting the CWEs of confirmed-reachable findings (10 of 226)

Supplementary material accompanying the article on security weaknesses and vulnerabilities in open-source AI libraries. This table was moved from the article to keep the text readable; the article refers to it by this file name.

## Most frequent CAPEC attack patterns exploiting the CWEs of confirmed-reachable findings (10 of 226)

| CAPEC ID | Name | Likelihood | Severity | Findings | Exploited CWEs | Affected repositories (count) |
|---|---|---|---|---|---|---|
| CAPEC-492 | Regular Expression Exponential Blowup | - | - | 39 | CWE-400, CWE-1333 | (19) altair, ColossalAI, CompreFace, danswerai, dash, determined, face_recognition, feast, FEDOT, igel, joliGEN, lightwood, minigrad, nn_builder, open-webui, rasa, ray, retro, zipline |
| CAPEC-147 | XML Ping of the Death | Low | Medium | 34 | CWE-400, CWE-770 | (13) altair, ColossalAI, CompreFace, danswerai, feast, FEDOT, igel, lightwood, minigrad, open-webui, rasa, ray, zipline |
| CAPEC-230 | Serialized Data with Nested Payloads | Medium | High | 27 | CWE-20, CWE-674, CWE-770 | (13) altair, ColossalAI, CompreFace, danswerai, feast, FEDOT, igel, lightwood, NeuroNER, open-webui, rasa, ray, retro |
| CAPEC-231 | Oversized Serialized Data Payloads | Medium | High | 27 | CWE-20, CWE-674, CWE-770 | (13) altair, ColossalAI, CompreFace, danswerai, feast, FEDOT, igel, lightwood, NeuroNER, open-webui, rasa, ray, retro |
| CAPEC-76 | Manipulating Web Input to File System Calls | High | Very High | 24 | CWE-22, CWE-285, CWE-346, CWE-59, CWE-77 | (15) cltk, ColossalAI, CompreFace, cornac, danswerai, evidently, face_recognition, fastapi, feast, igel, lightwood, open-webui, pydantic, ray, retro |
| CAPEC-227 | Sustained Client Engagement | - | - | 22 | CWE-400 | (13) altair, ColossalAI, CompreFace, danswerai, feast, FEDOT, igel, lightwood, minigrad, open-webui, rasa, ray, zipline |
| CAPEC-79 | Using Slashes in Alternate Encoding | High | High | 22 | CWE-20, CWE-22, CWE-200 | (14) cltk, ColossalAI, CompreFace, danswerai, evidently, fastapi, feast, igel, lightwood, minigrad, NeuroNER, pydantic, ray, retro |
| CAPEC-125 | Flooding | High | Medium | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| CAPEC-130 | Excessive Allocation | Medium | Medium | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
| CAPEC-197 | Exponential Data Expansion | High | Medium | 21 | CWE-770 | (9) altair, ColossalAI, danswerai, feast, FEDOT, lightwood, open-webui, rasa, ray |
