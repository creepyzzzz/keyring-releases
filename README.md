# Keyring releases

Signed builds of Keyring for its in-app updater, plus `keyring-agent.py`, the helper that lets an AI agent ask your phone for a key.

Latest: **0.8.1** (versionCode 18)

SHA-256 `f54b8351bae005fba6fbc9a1a3fa99e1d51d73310bf7c0c6784edc401e1a5044`

## keyring-agent

```
pip install cryptography
curl -fsSLO https://raw.githubusercontent.com/creepyzzzz/keyring-releases/main/keyring-agent.py
python3 keyring-agent.py pair --name "Claude Code"
python3 keyring-agent.py get github --env-file .env
```
