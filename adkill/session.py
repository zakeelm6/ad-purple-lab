import json
import os
from datetime import datetime

SESSION_DIR = os.path.expanduser("~/.adkill")
SESSION_FILE = os.path.join(SESSION_DIR, "session.json")


def _ensure_dir():
    os.makedirs(SESSION_DIR, exist_ok=True)


def new_session(dc_ip, domain, base_dn="", interface="eth0"):
    if not base_dn:
        parts = domain.split(".")
        base_dn = ",".join(f"dc={p}" for p in parts)
    dc_host = "dc01"
    session = {
        "dc_ip": dc_ip,
        "domain": domain,
        "base_dn": base_dn,
        "dc_host": dc_host,
        "interface": interface,
        "attacker_ip": "",
        "creds": [],
        "findings": [],
        "techniques_done": [],
        "hashes": {},
        "notes": [],
        "created": datetime.now().isoformat(),
        "updated": datetime.now().isoformat(),
    }
    _ensure_dir()
    save_session(session)
    return session


def load_session():
    if not os.path.exists(SESSION_FILE):
        return None
    with open(SESSION_FILE) as f:
        return json.load(f)


def save_session(session):
    _ensure_dir()
    session["updated"] = datetime.now().isoformat()
    with open(SESSION_FILE, "w") as f:
        json.dump(session, f, indent=2)


def add_cred(session, user, password, source="manual"):
    for c in session["creds"]:
        if c["user"] == user:
            c["pass"] = password
            c["source"] = source
            save_session(session)
            return
    session["creds"].append({"user": user, "pass": password, "source": source})
    save_session(session)


def add_hash(session, user, ntlm_hash):
    session["hashes"][user] = ntlm_hash
    save_session(session)


def add_finding(session, finding):
    if finding not in session["findings"]:
        session["findings"].append(finding)
        save_session(session)


def mark_done(session, technique_id, success=True):
    entry = {"id": technique_id, "success": success, "time": datetime.now().isoformat()}
    session["techniques_done"] = [t for t in session["techniques_done"] if t["id"] != technique_id]
    session["techniques_done"].append(entry)
    save_session(session)


def get_vars(session):
    v = {
        "dc_ip": session["dc_ip"],
        "domain": session["domain"],
        "base_dn": session["base_dn"],
        "dc_host": session["dc_host"],
        "interface": session.get("interface", "eth0"),
        "attacker_ip": session.get("attacker_ip", "ATTACKER_IP"),
        "wordlist": "/usr/share/wordlists/rockyou.txt",
        "user": "USER",
        "pass": "PASS",
        "password": "Password1",
        "ntlm_hash": "NTLM_HASH",
        "krbtgt_hash": "KRBTGT_HASH",
        "domain_sid": "S-1-5-21-...",
        "machine_hash": "MACHINE_HASH",
        "target_user": "TARGET_USER",
        "target_group": "TARGET_GROUP",
        "target_machine": "TARGET_MACHINE",
        "target_ip": "TARGET_IP",
        "pivot_ip": "PIVOT_IP",
        "ca_name": "CA_NAME",
        "ca_ip": "CA_IP",
        "template": "TEMPLATE",
        "backdoor_user": "BACKDOOR_USER",
        "domain_short": session["domain"].split(".")[0],
    }
    if session["creds"]:
        v["user"] = session["creds"][-1]["user"]
        v["pass"] = session["creds"][-1]["pass"]
    if session["hashes"]:
        if "administrator" in session["hashes"]:
            v["ntlm_hash"] = session["hashes"]["administrator"]
        if "krbtgt" in session["hashes"]:
            v["krbtgt_hash"] = session["hashes"]["krbtgt"]
        last_hash_user = list(session["hashes"].keys())[-1]
        if "ntlm_hash" not in session["hashes"]:
            v["ntlm_hash"] = session["hashes"][last_hash_user]
    return v
