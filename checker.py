"""Jenkins Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'no-security-realm', 'title': 'No security realm (unsecured Jenkins)', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'security_realm', 'values': ['none', 'unsecured', 'no_security'], 'good': 'ldap', 'fix': 'Configure a real security realm (LDAP/SSO/matrix users).'}, {'id': 'unsecured-authorization', 'title': 'Anyone-can-do-anything authorisation', 'severity': 'critical', 'category': 'auth', 'kind': 'contains', 'key': 'authorization_strategy', 'values': ['unsecured', 'anyone_can_do_anything'], 'good': 'matrix', 'fix': 'Use matrix/project-based authorisation with least privilege.'}, {'id': 'anonymous-read', 'title': 'Anonymous read access allowed', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'anonymous_read', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Remove anonymous permissions entirely.'}, {'id': 'signup-enabled', 'title': 'Public sign-up enabled', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'signup_enabled', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Disable sign-up; provision users via SSO/admin.'}, {'id': 'mfa-missing', 'title': 'MFA not enforced for Jenkins users', 'severity': 'high', 'category': 'auth', 'kind': 'missing', 'key': 'mfa_enforced', 'values': [], 'good': 'yes', 'fix': 'Enforce MFA at the IdP for all Jenkins users.'}, {'id': 'admin-count', 'title': 'Too many Jenkins admins', 'severity': 'medium', 'category': 'auth', 'kind': 'gt', 'key': 'admin_count', 'values': ['5'], 'good': '2', 'fix': 'Keep Overall/Administer to a small named group.'}, {'id': 'session-timeout', 'title': 'Session timeout too long', 'severity': 'low', 'category': 'auth', 'kind': 'gt', 'key': 'session_timeout_minutes', 'values': ['480'], 'good': '60', 'fix': 'Set a session timeout of 60 minutes or less.'}, {'id': 'remember-me', 'title': 'Remember-me enabled', 'severity': 'low', 'category': 'auth', 'kind': 'eq', 'key': 'remember_me', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Disable remember-me on a build controller.'}, {'id': 'api-token-unrestricted', 'title': 'API token creation unrestricted', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'api_token_unrestricted', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Restrict and expire API tokens; audit their use.'}, {'id': 'csrf-off', 'title': 'CSRF protection disabled', 'severity': 'high', 'category': 'web', 'kind': 'eq', 'key': 'csrf_protection', 'values': ['no', 'false', '0', 'disabled'], 'good': 'yes', 'fix': 'Enable CSRF crumb protection.'}, {'id': 'https-off', 'title': 'Jenkins not served over HTTPS', 'severity': 'high', 'category': 'web', 'kind': 'eq', 'key': 'https_enabled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Serve Jenkins only over HTTPS behind a reverse proxy.'}, {'id': 'weak-tls', 'title': 'Weak TLS versions allowed', 'severity': 'medium', 'category': 'web', 'kind': 'contains', 'key': 'tls_versions', 'values': ['sslv3', 'tls1.0', 'tls1.1'], 'good': 'tls1.2', 'fix': 'Allow only TLS 1.2 and above.'}, {'id': 'ldap-tls-verify-off', 'title': 'LDAP TLS verification off', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'ldap_tls_verify', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Verify the LDAP server certificate.'}, {'id': 'agent-to-controller-off', 'title': 'Agent-to-controller security disabled', 'severity': 'high', 'category': 'agents', 'kind': 'eq', 'key': 'agent_to_controller_security', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Enable agent-to-controller access control.'}, {'id': 'remoting-cli', 'title': 'Remoting CLI enabled', 'severity': 'medium', 'category': 'agents', 'kind': 'eq', 'key': 'remoting_cli_enabled', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Disable the remoting CLI.'}, {'id': 'old-agent-protocols', 'title': 'Old JNLP agent protocols enabled', 'severity': 'high', 'category': 'agents', 'kind': 'contains', 'key': 'agent_protocols', 'values': ['jnlp1', 'jnlp2', 'jnlp3'], 'good': 'jnlp4', 'fix': 'Allow only JNLP4 / WebSocket agents.'}, {'id': 'inbound-agent-port', 'title': 'Fixed inbound agent port exposed', 'severity': 'low', 'category': 'agents', 'kind': 'eq', 'key': 'inbound_agent_port', 'values': ['50000'], 'good': 'disabled', 'fix': 'Disable the fixed TCP agent port; use WebSocket agents.'}, {'id': 'controller-executors', 'title': 'Builds run on the controller', 'severity': 'medium', 'category': 'agents', 'kind': 'gt', 'key': 'controller_executors', 'values': ['0'], 'good': '0', 'fix': 'Set controller executors to 0; build only on agents.'}, {'id': 'agent-isolation', 'title': 'Agents not isolated / ephemeral', 'severity': 'medium', 'category': 'agents', 'kind': 'eq', 'key': 'agent_isolation', 'values': ['none', 'shared', 'static'], 'good': 'ephemeral', 'fix': 'Use ephemeral, single-job agents where possible.'}, {'id': 'docker-agent-privileged', 'title': 'Docker agents run privileged', 'severity': 'high', 'category': 'agents', 'kind': 'eq', 'key': 'docker_agent_privileged', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Never run build agents privileged.'}, {'id': 'script-console-open', 'title': 'Script console not admin-only', 'severity': 'high', 'category': 'code', 'kind': 'eq', 'key': 'script_console_admin_only', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Restrict the script console to admins only.'}, {'id': 'pipeline-sandbox-off', 'title': 'Pipeline Groovy sandbox off', 'severity': 'high', 'category': 'code', 'kind': 'eq', 'key': 'pipeline_sandbox', 'values': ['no', 'false', '0', 'disabled'], 'good': 'yes', 'fix': 'Keep the pipeline sandbox on; approve scripts rarely.'}, {'id': 'shared-library-untrusted', 'title': 'Shared libraries not from a trusted source', 'severity': 'medium', 'category': 'code', 'kind': 'eq', 'key': 'shared_library_trusted', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Load shared libraries only from a reviewed, pinned repo.'}, {'id': 'secrets-in-jenkinsfile', 'title': 'Secrets hard-coded in Jenkinsfiles', 'severity': 'high', 'category': 'secrets', 'kind': 'eq', 'key': 'secrets_in_jenkinsfile', 'values': ['yes', 'true', '1'], 'good': 'no', 'fix': 'Use the credentials store; never hard-code secrets.'}, {'id': 'plaintext-password', 'title': 'Plaintext password in config', 'severity': 'critical', 'category': 'secrets', 'kind': 'present', 'key': 'password', 'values': [], 'good': '', 'fix': 'Never store passwords in Jenkins config files.'}, {'id': 'credentials-encryption-missing', 'title': 'Credentials encryption/backup not noted', 'severity': 'medium', 'category': 'secrets', 'kind': 'missing', 'key': 'credentials_encryption', 'values': [], 'good': 'yes', 'fix': 'Protect JENKINS_HOME secrets and back them up encrypted.'}, {'id': 'credential-masking-off', 'title': 'Credential masking in logs off', 'severity': 'medium', 'category': 'secrets', 'kind': 'eq', 'key': 'credential_masking', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Mask credentials in console logs.'}, {'id': 'webhook-signature-off', 'title': 'Webhook signature verification off', 'severity': 'high', 'category': 'integrations', 'kind': 'eq', 'key': 'webhook_signature_verify', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Verify webhook signatures/secrets on every trigger.'}, {'id': 'webhook-secret-missing', 'title': 'No webhook secret configured', 'severity': 'high', 'category': 'integrations', 'kind': 'missing', 'key': 'webhook_secret_configured', 'values': [], 'good': 'yes', 'fix': 'Configure a webhook secret so builds cannot be forged.'}, {'id': 'outdated-plugins', 'title': 'Outdated plugins present', 'severity': 'medium', 'category': 'updates', 'kind': 'gt', 'key': 'outdated_plugins', 'values': ['0'], 'good': '0', 'fix': 'Update plugins promptly; Jenkins CVEs are frequent.'}, {'id': 'plugin-update-schedule-missing', 'title': 'No plugin update schedule noted', 'severity': 'medium', 'category': 'updates', 'kind': 'missing', 'key': 'plugin_update_schedule', 'values': [], 'good': 'weekly', 'fix': 'Review plugin security updates weekly.'}, {'id': 'core-patch-schedule-missing', 'title': 'No core patch schedule noted', 'severity': 'medium', 'category': 'updates', 'kind': 'missing', 'key': 'core_patch_schedule', 'values': [], 'good': 'monthly', 'fix': 'Patch the Jenkins core (LTS) monthly or faster.'}, {'id': 'backup-schedule-missing', 'title': 'No JENKINS_HOME backup schedule noted', 'severity': 'high', 'category': 'backup', 'kind': 'missing', 'key': 'backup_schedule', 'values': [], 'good': 'daily', 'fix': 'Back up JENKINS_HOME daily and test restores.'}, {'id': 'backup-unencrypted', 'title': 'Backups not encrypted', 'severity': 'medium', 'category': 'backup', 'kind': 'eq', 'key': 'backup_encrypted', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Encrypt backups; they contain credentials.'}, {'id': 'audit-trail-missing', 'title': 'No audit trail enabled', 'severity': 'medium', 'category': 'logging', 'kind': 'missing', 'key': 'audit_trail_enabled', 'values': [], 'good': 'yes', 'fix': 'Enable an audit trail plugin and ship logs off-box.'}, {'id': 'log-retention-short', 'title': 'Log retention too short', 'severity': 'low', 'category': 'logging', 'kind': 'lt', 'key': 'log_retention_days', 'values': ['30'], 'good': '90', 'fix': 'Keep Jenkins logs at least 90 days.'}, {'id': 'workspace-cleanup-off', 'title': 'Workspace cleanup disabled', 'severity': 'low', 'category': 'data', 'kind': 'eq', 'key': 'workspace_cleanup', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Clean workspaces so secrets/artifacts do not linger.'}, {'id': 'config-as-code-missing', 'title': 'Configuration as Code not used', 'severity': 'low', 'category': 'governance', 'kind': 'missing', 'key': 'config_as_code', 'values': [], 'good': 'yes', 'fix': 'Manage Jenkins config as reviewed code (JCasC).'}]

def norm_key(k):
    return re.sub(r"[^a-z0-9.]","",k.strip().lower().replace("_","-").replace("-","_")) if False else k.strip().lower().replace("-","_")
# canonical: lower-case, '-' -> '_', keep dots for dotted keys
def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|presharedkey|secret|cookie|token)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    """Return dict canon_key -> list of raw values (strings)."""
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}
