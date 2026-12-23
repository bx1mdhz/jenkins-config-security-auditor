# Jenkins Config Security Auditor

Offline auditor for Jenkins controller security settings: security realm, authorisation, CSRF, agents, credentials, plugins, backups and hardening. Flask + SQLite.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (38)

- [critical] No security realm (unsecured Jenkins) (auth)
- [critical] Anyone-can-do-anything authorisation (auth)
- [high] Anonymous read access allowed (auth)
- [high] Public sign-up enabled (auth)
- [high] MFA not enforced for Jenkins users (auth)
- [medium] Too many Jenkins admins (auth)
- [low] Session timeout too long (auth)
- [low] Remember-me enabled (auth)
- [medium] API token creation unrestricted (auth)
- [high] CSRF protection disabled (web)
- [high] Jenkins not served over HTTPS (web)
- [medium] Weak TLS versions allowed (web)
- [high] LDAP TLS verification off (auth)
- [high] Agent-to-controller security disabled (agents)
- [medium] Remoting CLI enabled (agents)
- [high] Old JNLP agent protocols enabled (agents)
- [low] Fixed inbound agent port exposed (agents)
- [medium] Builds run on the controller (agents)
- [medium] Agents not isolated / ephemeral (agents)
- [high] Docker agents run privileged (agents)
- [high] Script console not admin-only (code)
- [high] Pipeline Groovy sandbox off (code)
- [medium] Shared libraries not from a trusted source (code)
- [high] Secrets hard-coded in Jenkinsfiles (secrets)
- [critical] Plaintext password in config (secrets)
- [medium] Credentials encryption/backup not noted (secrets)
- [medium] Credential masking in logs off (secrets)
- [high] Webhook signature verification off (integrations)
- [high] No webhook secret configured (integrations)
- [medium] Outdated plugins present (updates)
- [medium] No plugin update schedule noted (updates)
- [medium] No core patch schedule noted (updates)
- [high] No JENKINS_HOME backup schedule noted (backup)
- [medium] Backups not encrypted (backup)
- [medium] No audit trail enabled (logging)
- [low] Log retention too short (logging)
- [low] Workspace cleanup disabled (data)
- [low] Configuration as Code not used (governance)

## License

MIT — see [LICENSE](LICENSE).
