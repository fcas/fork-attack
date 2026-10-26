# Libraries and repositories most associated with each CWE level

Supplementary material accompanying the article on security weaknesses and vulnerabilities in open-source AI libraries (Results section, CWE hierarchy analysis). For each CWE abstraction level (Pillar, Category, Class, Base, Variant, View), it lists the libraries with multiple associations and the repositories most affected, in the order given in the article, together with the CVEs whose inherited CWE mapping points directly to a Pillar. The occurrence counts per CWE are in `supplementary/cwe_tables.md`.

## CWE Pillars

Libraries with multiple Pillar associations include ray and igel (8 distinct Pillars each) and mlflow (7).

### Repositories most affected by CWE Pillars (top 12 by number of distinct Pillar associations)

1. igel
2. ray
3. aim
4. CompreFace
5. cornac
6. evidently
7. mlflow
8. NeuroNER
9. nn_builder
10. ColossalAI
11. feast
12. mindsdb

## CWE Categories

### Libraries with multiple CWE Category associations (top 33 by number of distinct Category associations)

1. Flask-Cors
2. GitPython
3. Jinja2
4. Pillow
5. Werkzeug
6. aim
7. aiohttp
8. cryptography
9. dulwich
10. gradio
11. ipython
12. jupyter-server
13. jupyterlab
14. langchain
15. litestar
16. lxml
17. mistune
18. mlflow
19. nltk
20. notebook
21. numpy
22. onnx
23. pip
24. pyjwt
25. python-multipart
26. starlette
27. tensorflow
28. tensorflow-gpu
29. torch
30. tornado
31. transformers
32. uv
33. virtualenv

### Repositories most affected by CWE Categories (top 12 by number of distinct Category associations)

1. ColossalAI
2. CompreFace
3. cornac
4. evidently
5. feast
6. igel
7. lightwood
8. mindsdb
9. mlflow
10. open-webui
11. ray
12. zipline

## CWE Classes

### Libraries with multiple CWE Class associations (top 29 by number of distinct Class associations)

1. Flask-Cors
2. GitPython
3. Jinja2
4. Pillow
5. Werkzeug
6. aim
7. aiohttp
8. cryptography
9. docling
10. gradio
11. hermes-agent
12. jupyter-server
13. jupyterlab
14. keras
15. langchain
16. lxml
17. mistune
18. mlflow
19. nltk
20. onnx
21. pip
22. pyjwt
23. python-multipart
24. setuptools
25. starlette
26. tensorflow
27. tensorflow-gpu
28. tornado
29. urllib3

### Repositories most affected by CWE Classes (top 25 by number of distinct Class associations)

1. ColossalAI
2. CompreFace
3. NeuroNER
4. aim
5. altair
6. blaze
7. cleanlab
8. cltk
9. cornac
10. cortex
11. danswerai
12. determined
13. evidently
14. feast
15. gradio
16. igel
17. lightwood
18. matplotlib
19. mindsdb
20. mlflow
21. nn_builder
22. open-webui
23. ray
24. superset
25. zipline

## CWE Bases

### Libraries with multiple CWE Base associations (top 13 by number of distinct Base associations)

1. Flask-Cors
2. GitPython
3. Pillow
4. aiohttp
5. cryptography
6. gradio
7. jupyterlab
8. mlflow
9. onnx
10. pyjwt
11. tensorflow
12. tensorflow-gpu
13. torch

### Repositories most affected by CWE Bases (top 37 by number of distinct Base associations)

1. ColossalAI
2. CompreFace
3. DIGITS
4. NeuroNER
5. aim
6. altair
7. backprop
8. blaze
9. cleanlab
10. cltk
11. cornac
12. cortex
13. danswerai
14. determined
15. evidently
16. face_recognition
17. feast
18. gradio
19. igel
20. joligen
21. langflow
22. lightwood
23. matplotlib
24. mindsdb
25. mlflow
26. nn_builder
27. open-webui
28. pytorch
29. pytorch-lightning
30. ray
31. retro
32. skbel
33. streamlit
34. superset
35. tpot
36. transformers
37. zipline

## CWE Variants

### Libraries with multiple CWE Variant associations (top 13 by number of distinct Variant associations)

1. GitPython
2. Pillow
3. Werkzeug
4. aiohttp
5. gradio
6. jupyterlab
7. litestar
8. mlflow
9. onnx
10. pip
11. python-multipart
12. tensorflow
13. tensorflow-gpu

### Repositories most affected by CWE Variants (top 37 by number of distinct Variant associations)

1. ColossalAI
2. CompreFace
3. DIGITS
4. DeepPavlov
5. NeuroNER
6. PyTorchCV
7. aim
8. altair
9. blaze
10. bokeh
11. cleanlab
12. cltk
13. cornac
14. cortex
15. danswerai
16. deepface
17. determined
18. evidently
19. feast
20. gradio
21. igel
22. langflow
23. lightwood
24. matplotlib
25. mindsdb
26. mlflow
27. nn_builder
28. numpy
29. open-webui
30. pysyft
31. pytorch
32. ray
33. retro
34. streamlit
35. superset
36. transformers
37. zipline

## CWE Views

### Libraries with multiple CWE View associations (top 10 by number of distinct View associations)

1. aim
2. gradio
3. Jinja2
4. jupyterlab
5. mlflow
6. nltk
7. onnx
8. setuptools
9. tensorflow
10. tensorflow-gpu

### Repositories most affected by CWE Views (top 10 by number of distinct View associations)

1. aim
2. autogluon
3. blaze
4. cleanlab
5. cltk
6. ColossalAI
7. CompreFace
8. cornac
9. cortex
10. determined

## Pillar-mapped CVEs

Sixteen CVE-to-CWE mappings inherited from upstream tagging (the NVD `weaknesses` field and Dependabot's advisory records) point directly to one of 4 Pillars, the *Discouraged* level in MITRE's CWE vulnerability-mapping guidance. They span 8 dependencies and 37 repositories. No CVE in the CKG maps directly to a Category (the *Prohibited* level).

| Pillar | CVEs |
|---|---|
| CWE-682 (Incorrect Calculation) | CVE-2021-41222 |
| CWE-693 (Protection Mechanism Failure) | CVE-2024-56326, CVE-2019-10906, CVE-2026-28500 |
| CWE-697 (Incorrect Comparison) | CVE-2023-25666, CVE-2023-25669, CVE-2023-25673, CVE-2023-25675, CVE-2023-27579, CVE-2021-34141, CVE-2026-59890 |
| CWE-284 (Improper Access Control) | CVE-2024-4263, CVE-2024-6221, CVE-2026-8147, CVE-2026-3198, CVE-2026-2734 |

Dependencies (8): `jinja2`, `tensorflow`, `tensorflow-gpu`, `numpy`, `onnx`, `setuptools`, `mlflow`, `Flask-Cors`.
