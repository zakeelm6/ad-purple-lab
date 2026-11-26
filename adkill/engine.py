from techniques import TECHNIQUES, PHASES


DECISION_RULES = [
    # (finding, suggested_technique_id, reason)
    ("ports-open", "ldap-anon", "AD ports open -> try anonymous LDAP"),
    ("ports-open", "smb-null", "AD ports open -> try an SMB null session"),
    ("ports-open", "dns-enum", "Port 53 open -> enumerate DNS"),
    ("ldap-anon-ok", "asrep-roast", "Anonymous LDAP -> users.txt -> AS-REP Roast"),
    ("ldap-anon-ok", "kerb-userenum", "Users found -> confirm with Kerbrute"),
    ("asrep-users", "asrep-roast", "DONT_REQ_PREAUTH accounts -> AS-REP Roast"),
    ("spn-users", "kerberoast", "Accounts with an SPN -> Kerberoasting"),
    ("cred-found", "bloodhound", "First cred -> BloodHound / adpath collection"),
    ("cred-found", "share-enum", "First cred -> enumerate shares"),
    ("cred-found", "gpp-passwords", "First cred -> look for GPP passwords"),
    ("cred-found", "laps", "First cred -> try LAPS"),
    ("cred-found", "adcs-enum", "First cred -> enumerate ADCS"),
    ("cred-found", "kerberoast", "First cred -> Kerberoasting"),
    ("acl-path", "acl-abuse", "ACL path identified -> abuse the ACLs"),
    ("genericwrite", "kerberoast", "GenericWrite -> targeted Kerberoasting (set an SPN)"),
    ("dnsadmins-member", "dnsadmins", "DnsAdmins member -> DNS DLL injection"),
    ("dcsync-rights", "dcsync", "GetChanges/GetChangesAll rights -> DCSync"),
    ("admin-hash", "pth", "Admin hash -> Pass-the-Hash"),
    ("krbtgt-hash", "golden-ticket", "krbtgt hash -> Golden Ticket"),
    ("adcs-vulnerable", "adcs-abuse", "Vulnerable ADCS template -> ESC1/ESC8"),
    ("unconstrained-deleg", "delegation-uncon", "Machine trusted for delegation -> capture a TGT"),
    ("constrained-deleg", "delegation-con", "Constrained delegation -> S4U abuse"),
    ("rbcd-possible", "delegation-con", "GenericWrite on a machine -> RBCD"),
    ("domain-admin", "golden-ticket", "Domain Admin -> Golden Ticket persistence"),
    ("domain-admin", "dcsync-backdoor", "Domain Admin -> stealthy DCSync backdoor"),
    ("domain-admin", "adminsdholder", "Domain Admin -> AdminSDHolder persistence"),
    ("no-lockout", "password-spray", "No lockout -> safe password spray"),
    ("dc-access", "ntds-extract", "Local admin on the DC -> direct NTDS.dit extraction"),
    ("multi-network", "ligolo", "Machine with 2+ interfaces -> Ligolo-ng tunnel to the internal network"),
    ("multi-network", "chisel", "Alternative: Chisel tunnel if tun is not possible"),
    ("linux-pivot", "sshuttle", "Linux pivot with SSH -> sshuttle (transparent VPN)"),
    ("foothold", "lateral-exec", "Machine compromised -> lateral movement (psexec, evil-winrm, wmiexec)"),
    ("cred-found", "lateral-exec", "Valid creds -> try exec on other machines"),
    ("admin-hash", "lateral-exec", "Admin hash -> PtH lateral across domain machines"),
]

FINDING_LABELS = {
    "ports-open": "AD ports open (88,389,445)",
    "ldap-anon-ok": "Anonymous LDAP works",
    "ldap-anon-fail": "Anonymous LDAP blocked",
    "smb-null-ok": "SMB null session works",
    "asrep-users": "AS-REP accounts found",
    "spn-users": "Accounts with an SPN found",
    "cred-found": "First credential obtained",
    "acl-path": "ACL path identified (BloodHound/adpath)",
    "genericwrite": "GenericWrite on an object",
    "dnsadmins-member": "Member of the DnsAdmins group",
    "dcsync-rights": "DCSync rights (GetChanges/GetChangesAll)",
    "admin-hash": "Administrator NTLM hash obtained",
    "krbtgt-hash": "krbtgt hash obtained",
    "domain-admin": "Domain Admin reached",
    "adcs-vulnerable": "Vulnerable ADCS template (ESC1-ESC8)",
    "unconstrained-deleg": "Machine with unconstrained delegation",
    "constrained-deleg": "Constrained delegation found",
    "rbcd-possible": "RBCD possible (GenericWrite on a machine)",
    "no-lockout": "No lockout policy",
    "dc-access": "Local admin access on the DC",
    "responder-hash": "NTLMv2 hash captured (Responder)",
    "multi-network": "Compromised machine with 2+ network interfaces",
    "linux-pivot": "Pivot is a Linux machine (SSH available)",
    "foothold": "Foothold obtained (shell on a machine)",
}


def suggest_next(session):
    findings = set(session.get("findings", []))
    done_ids = {t["id"] for t in session.get("techniques_done", []) if t["success"]}

    suggestions = []
    seen = set()
    for finding, tech_id, reason in DECISION_RULES:
        if finding in findings and tech_id not in done_ids and tech_id not in seen:
            tech = get_technique(tech_id)
            if tech:
                suggestions.append({"technique": tech, "reason": reason})
                seen.add(tech_id)

    if not findings:
        suggestions.append({
            "technique": get_technique("port-scan"),
            "reason": "No findings yet -> start with a port scan",
        })

    return suggestions


def get_technique(tech_id):
    for t in TECHNIQUES:
        if t["id"] == tech_id:
            return t
    return None


def get_phase_techniques(phase_id):
    return [t for t in TECHNIQUES if t["phase"] == phase_id]


def get_progress(session):
    done_ids = {t["id"] for t in session.get("techniques_done", []) if t["success"]}
    failed_ids = {t["id"] for t in session.get("techniques_done", []) if not t["success"]}
    result = []
    for phase in PHASES:
        techs = get_phase_techniques(phase["id"])
        phase_done = [t for t in techs if t["id"] in done_ids]
        phase_fail = [t for t in techs if t["id"] in failed_ids]
        result.append({
            "phase": phase,
            "total": len(techs),
            "done": len(phase_done),
            "failed": len(phase_fail),
            "techniques": techs,
            "done_ids": done_ids,
            "failed_ids": failed_ids,
        })
    return result
