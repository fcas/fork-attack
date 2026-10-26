# Hard-coded secret findings

Hard-coded secret findings by rule/secret type, Semgrep SAST versus GitHub Secret Scanning
(article, Section "Exposed Credentials"). Semgrep counts keep all file languages; GitHub's
alerts carry no severity and are all flagged `publicly_leaked: true`, shown as "Leaked".

| Source | Rule / secret type | Count | Severity | Repositories affected |
|---|---|---:|---|---|
| Semgrep SAST | python-pyjwt-hardcoded-secret | 26 | Medium | fastapi (22), feast (3), mlflow (1) |
| Semgrep SAST | detected-bcrypt-hash | 18 | High | fastapi (17), CompreFace (1) |
| Semgrep SAST | jwt-python-hardcoded-secret | 14 | High | fastapi (11), feast (3) |
| Semgrep SAST | hardcoded-aws-secretaccesskey | 9 | Medium | langfuse (9) |
| Semgrep SAST | detected-generic-api-key | 4 | High | litellm (1), superset (1), ray (1), SynapseML (1) |
| Semgrep SAST | detected-jwt-token | 3 | High | litellm (1), superset (1), scikit-image (1) |
| Semgrep SAST | flask-hardcoded-database-password-uri | 3 | Medium | PySyft (3) |
| Semgrep SAST | detected-generic-secret | 2 | High | mindsdb (1), danswerai (1) |
| Semgrep SAST | hardcoded-jwt-secret | 2 | Medium | superset (2) |
| Semgrep SAST | python-requests-hardcoded-auth | 2 | Medium | sympy (2) |
| Semgrep SAST | detected-facebook-oauth | 2 | High | dash (2) |
| Semgrep SAST | detected-telegram-bot-api-key | 2 | High | rasa (2) |
| Semgrep SAST | detected-google-oauth-access-token | 1 | High | litellm (1) |
| Semgrep SAST | detected-pgp-private-key-block | 1 | High | litellm (1) |
| Semgrep SAST | detected-aws-access-key-id-value | 1 | High | spaCy (1) |
| Semgrep SAST | detected-private-key | 1 | High | PySyft (1) |
| Semgrep SAST | detected-mailgun-api-key | 1 | High | ray (1) |
| Semgrep SAST | hardcoded-password-default-argument | 1 | Medium | pynlpl (1) |
| GitHub Secret Scanning | Hugging Face User Access Token | 3 | Leaked | litellm (2), langflow (1) |
| GitHub Secret Scanning | Replicate API Token | 2 | Leaked | litellm (2) |
| GitHub Secret Scanning | Amazon AWS Temporary Access Key ID | 1 | Leaked | mindsdb (1) |
| GitHub Secret Scanning | Google Cloud Service Account Credentials | 1 | Leaked | mindsdb (1) |
| GitHub Secret Scanning | Amazon AWS Secret Access Key | 1 | Leaked | mist (1) |
| GitHub Secret Scanning | Amazon AWS Access Key ID | 1 | Leaked | mist (1) |
| GitHub Secret Scanning | Mapbox Secret Access Token | 1 | Leaked | superset (1) |
| **Total** |  | **103** | **50 High / 43 Medium / 10 Leaked** | **20 repositories** |
