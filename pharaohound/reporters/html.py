#!/usr/bin/env python3
"""
reporters.html — State-of-the-art Interactive HTML Security Dashboard & Graph Reporter.
Generates a self-contained, high-performance HTML graph with node filtering, search,
interactive node/edge inspector, attack path chains, copyable playbooks, and dark glassmorphic UI.
"""

from __future__ import annotations

import html as _html
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..intelligence import EDGE_INTELLIGENCE


# ---------------------------------------------------------------------------
# XSS / HTML-injection hardening (added 2026-12-26)
#
# AD object names, descriptions, SPNs, finding text and command strings are
# environment-controlled data. Any of it that reaches the report unescaped is
# a stored-XSS vector the moment the operator opens the HTML. The two helpers
# below are the single escaping discipline used throughout this module:
#   * _esc()       for every value interpolated into the HTML *body*.
#   * _safe_json() for every object embedded inside an inline <script>.
# The client-side JS also re-escapes this data (see the `esc()` helper in the
# generated <script>) before any innerHTML use, so the defense is layered.
# ---------------------------------------------------------------------------
def _esc(value: Any) -> str:
    """HTML-escape any value for safe insertion into the report's HTML body."""
    return _html.escape("" if value is None else str(value), quote=True)


def _safe_json(obj: Any) -> str:
    """json.dumps() hardened for embedding inside an inline <script> block.

    json.dumps escapes quotes and backslashes but NOT ``<``, ``>`` or ``&``,
    so a value containing ``</script>`` would terminate the script element and
    break out into HTML regardless of JS string quoting. We additionally
    escape those three characters, plus the U+2028/U+2029 line separators that
    are illegal in JS string literals, as ``\\uXXXX`` so the payload stays
    inert JSON text.
    """
    return (
        json.dumps(obj)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def format_display_label(name: str) -> str:
    """Format long AD object names into clean, readable graph node labels."""
    if not name:
        return ""
    upper = name.upper()
    # Handle Foreign Security Principals / SIDs
    if "FOREIGNSECURITYPRINCIPALS" in upper or upper.startswith("CN=S-1-5-"):
        parts = [p.strip() for p in name.split(",")]
        sid = parts[0].replace("CN=", "").replace("cn=", "")
        return f"FSP: {sid}"
    
    # Handle long Pre-Windows 2000 group
    if "PRE-WINDOWS 2000 COMPATIBLE ACCESS" in upper:
        domain_part = name.split("@")[-1] if "@" in name else ""
        return f"Pre-W2K Access\n@{domain_part}" if domain_part else "Pre-W2K Access"
        
    # Handle standard emails / user principals
    if "@" in name:
        u, d = name.split("@", 1)
        if len(u) > 16:
            u = u[:13] + "..."
        return f"{u}\n@{d}"
        
    # Truncate any long string > 22 chars
    if len(name) > 22:
        return name[:20] + "..."
    return name


def generate_html_report(
    filepath: str,
    stats: Dict[str, int],
    domain: str,
    findings: List[Dict[str, Any]],
    attack_paths: List[Dict[str, Any]],
    recommendations: List[Dict[str, Any]],
    store: Optional[Any] = None,
) -> str:
    # 1. EXTRACT GRAPH NODES AND EDGES
    nodes_registry: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []

    def add_node(name: str, node_type: str, severity: str = "INFO", details: str = ""):
        if not name:
            return
        clean_name = name.upper()
        if clean_name not in nodes_registry:
            shape_map = {
                "user": "dot",
                "computer": "square",
                "group": "triangle",
                "gpo": "database",
                "ou": "box",
                "domain": "star",
                "ca": "hexagon",
                "certtemplate": "diamond",
                "azure": "ellipse",
            }
            color_map = {
                "user": "#38bdf8",        # Sky Blue
                "computer": "#c084fc",    # Purple Accent
                "group": "#2dd4bf",       # Teal Accent
                "gpo": "#fbbf24",        # Amber Gold
                "ou": "#94a3b8",         # Slate Grey
                "domain": "#f43f5e",     # Crimson Red
                "ca": "#f59e0b",         # Gold Orange
                "certtemplate": "#22d3ee",# Cyan
                "azure": "#818cf8",      # Indigo Blue
            }
            
            # Default color
            node_color = color_map.get(node_type.lower(), "#94a3b8")
            if severity == "CRITICAL":
                node_color = "#f43f5e"
            elif severity == "HIGH":
                node_color = "#fbbf24"

            nodes_registry[clean_name] = {
                "id": clean_name,
                "label": format_display_label(name),
                "full_name": name,
                "shape": shape_map.get(node_type.lower(), "dot"),
                "color": node_color,
                "type": node_type.upper(),
                "severity": severity,
                "details": details or f"Type: {node_type.upper()}\nName: {name}",
            }

    # Add default root attacker/users
    add_node("ANY DOMAIN USER", "user", "INFO")
    add_node("ANY ATTACKER", "user", "INFO")

    # Ingest full AD topology if store is provided
    if store is not None:
        from ..models import is_high_value_group_name, _extract_sid
        
        # 1. Add ALL AD Objects
        for obj in store.all_objects():
            if not obj.name or obj.object_type == "acl":
                continue
            sev = "INFO"
            if obj.highvalue or obj.admincount or is_high_value_group_name(obj.name):
                sev = "CRITICAL"
            elif obj.extras.get("hasspn") or obj.extras.get("unconstraineddelegation") or obj.extras.get("dontreqpreauth"):
                sev = "HIGH"
            
            details = f"Type: {obj.object_type.upper()}\nName: {obj.name}\nSID: {obj.sid}"
            if obj.domain:
                details += f"\nDomain: {obj.domain}"
            if obj.admincount:
                details += "\nAdminCount: True"
            if obj.extras.get("spns"):
                details += f"\nSPNs: {', '.join(obj.extras['spns'])}"

            add_node(obj.name, obj.object_type, sev, details)

        # 2. Add ALL Group Memberships (MemberOf)
        for group in store.groups.values():
            g_name = group.name.upper()
            members = group.extras.get("members", []) or (group.raw.get("Members", []) if isinstance(group.raw, dict) else [])
            for member in members:
                m_sid = _extract_sid(member) if isinstance(member, dict) else str(member)
                m_obj = store.resolve_sid(m_sid)
                m_name = m_obj.name if m_obj and m_obj.name and m_obj.name != "Unknown" else m_sid
                if m_name and m_name.upper() != g_name:
                    m_type = m_obj.object_type if m_obj and m_obj.object_type != "unknown" else "user"
                    add_node(m_name, m_type)
                    edges.append({
                        "from": m_name.upper(),
                        "to": g_name,
                        "label": "MemberOf",
                        "title": f"Group Membership: {m_name} → {group.name}",
                        "color": {"color": "#2dd4bf"},
                        "intel_key": "MemberOf",
                    })

        # 3. Add ALL ACL Control Edges (Aces)
        for obj in store.all_objects():
            t_name = obj.name.upper()
            for ace in obj.aces:
                if not isinstance(ace, dict):
                    continue
                p_sid = ace.get("PrincipalSID") or ace.get("ObjectIdentifier")
                right = ace.get("RightName")
                if not p_sid or not right:
                    continue
                p_obj = store.resolve_sid(p_sid)
                p_name = p_obj.name if p_obj and p_obj.name and p_obj.name != "Unknown" else p_sid
                if p_name and p_name.upper() != t_name:
                    p_type = p_obj.object_type if p_obj and p_obj.object_type != "unknown" else "user"
                    add_node(p_name, p_type)
                    is_crit = right in ["GenericAll", "WriteDacl", "WriteOwner", "Owns", "DCSync", "AllExtendedRights", "ForceChangePassword"]
                    edges.append({
                        "from": p_name.upper(),
                        "to": t_name,
                        "label": right,
                        "title": f"ACL Control Right: {p_name} has {right} on {obj.name}",
                        "color": {"color": "#f43f5e" if is_crit else "#fbbf24"},
                        "intel_key": right,
                    })

        # 4. Add Computer Sessions & Local Admin Rights
        for comp in store.computers.values():
            c_name = comp.name.upper()
            for admin in comp.extras.get("local_admins", []):
                a_sid = _extract_sid(admin) if isinstance(admin, dict) else str(admin)
                a_obj = store.resolve_sid(a_sid)
                a_name = a_obj.name if a_obj and a_obj.name else a_sid
                if a_name:
                    add_node(a_name, a_obj.object_type if a_obj else "user")
                    edges.append({
                        "from": a_name.upper(),
                        "to": c_name,
                        "label": "AdminTo",
                        "title": f"Local Admin: {a_name} is Admin on {comp.name}",
                        "color": {"color": "#f43f5e"},
                        "intel_key": "AdminTo",
                    })

    # Parse findings to construct nodes and edges
    for f in findings:
        title = f.get("title", "")
        sev = f.get("severity", "INFO")
        for item in f.get("data", []):
            # 1. ACLs
            if "principal" in item and "source_object" in item:
                p_type = item.get("principal_type", "user")
                t_type = item.get("source_type", "user")
                add_node(item["principal"], p_type, sev)
                add_node(item["source_object"], t_type, sev)
                
                # Check for high-value tag to upgrade node styling
                if item.get("in_high_value_group"):
                    nodes_registry[item["principal"].upper()]["color"] = "#f43f5e" # Red
                
                edges.append({
                    "from": item["principal"].upper(),
                    "to": item["source_object"].upper(),
                    "label": item.get("right", "Control"),
                    "title": f"Finding: {title}\nPermission: {item.get('right')}\nSeverity: {sev}",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": item.get("right"),
                })

            # 2. Kerberoasting
            elif "name" in item and "spns" in item:
                add_node(item["name"], "user", sev)
                edges.append({
                    "from": "ANY DOMAIN USER",
                    "to": item["name"].upper(),
                    "label": "Kerberoastable SPN",
                    "title": f"Finding: {title}\nUser holds an SPN, vulnerable to offline cracking.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "Kerberoastable",
                })

            # 3. LAPS
            elif "reader" in item and "target_computer" in item:
                add_node(item["reader"], "user", sev)
                add_node(item["target_computer"], "computer", sev)
                edges.append({
                    "from": item["reader"].upper(),
                    "to": item["target_computer"].upper(),
                    "label": "Read LAPS Password",
                    "title": f"Finding: {title}\nCan read local administrator password.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "ReadLAPSPassword",
                })

            # 4. DCSync
            elif "account" in item and "domain" in item:
                add_node(item["account"], "user", sev)
                add_node(item["domain"], "domain", sev)
                edges.append({
                    "from": item["account"].upper(),
                    "to": item["domain"].upper(),
                    "label": "DCSync Rights",
                    "title": f"Finding: {title}\nCan request password replication sync.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "DCSync",
                })

            # 5. Shadow Credentials
            elif "attacker" in item and "target" in item:
                t_type = item.get("target_type", "computer")
                add_node(item["attacker"], "user", sev)
                add_node(item["target"], t_type, sev)
                edges.append({
                    "from": item["attacker"].upper(),
                    "to": item["target"].upper(),
                    "label": "Write KeyCredentialLink",
                    "title": f"Finding: {title}\nCan take over via Shadow Credentials.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "AddKeyCredentialLink",
                })

            # 6. GPO Abuse (Direct Write)
            elif "attacker" in item and "gpo" in item:
                add_node(item["attacker"], "user", sev)
                add_node(item["gpo"], "gpo", sev)
                edges.append({
                    "from": item["attacker"].upper(),
                    "to": item["gpo"].upper(),
                    "label": "Write GPO",
                    "title": f"Finding: {title}\nCan edit Group Policy Object settings.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "GPLink",
                })

            # GPO linked to high-value OU
            elif "gpo" in item and "ou" in item:
                add_node(item["gpo"], "gpo", sev)
                add_node(item["ou"], "ou", sev)
                edges.append({
                    "from": item["gpo"].upper(),
                    "to": item["ou"].upper(),
                    "label": "GPLink",
                    "title": f"Finding: {title}\nGPO linked to High-Value OU.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "GPLink",
                })

            # AD CS template/CA misconfiguration
            elif "esc" in item:
                esc = item["esc"]
                ca = item.get("ca")
                tpl = item.get("template")
                computer = item.get("computer")
                principal = item.get("principal")
                enrollers = item.get("enrollers")
                
                target_node = ""
                if tpl:
                    add_node(tpl, "certtemplate", sev)
                    target_node = tpl
                elif ca:
                    add_node(ca, "ca", sev)
                    target_node = ca
                elif computer:
                    add_node(computer, "computer", sev)
                    target_node = computer
                
                if target_node:
                    if enrollers:
                        for enroller in enrollers:
                            add_node(enroller, "user", sev)
                            edges.append({
                                "from": enroller.upper(),
                                "to": target_node.upper(),
                                "label": f"{esc} Enroll",
                                "title": f"Finding: {title}\nCan enroll on template/CA via {esc}.",
                                "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                                "intel_key": f"ADCS_{esc}",
                            })
                    elif principal:
                        add_node(principal, "user", sev)
                        edges.append({
                            "from": principal.upper(),
                            "to": target_node.upper(),
                            "label": f"{esc} Abuse",
                            "title": f"Finding: {title}\nCan abuse template/CA via {esc}.",
                            "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                            "intel_key": f"ADCS_{esc}",
                        })
                    else:
                        edges.append({
                            "from": "ANY ATTACKER",
                            "to": target_node.upper(),
                            "label": f"{esc} Vulnerable",
                            "title": f"Finding: {title}\nCA/Template/DC has {esc} misconfiguration.",
                            "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                            "intel_key": f"ADCS_{esc}",
                        })

            # Domain Trust
            elif "direction" in item and "source" in item and "target" in item:
                add_node(item["source"], "domain", sev)
                add_node(item["target"], "domain", sev)
                label = f"{item['direction']} Trust"
                edges.append({
                    "from": item["source"].upper(),
                    "to": item["target"].upper(),
                    "label": label,
                    "title": f"Finding: {title}\nTrust direction: {item['direction']}\nSID Filtering: {'Enabled' if item.get('sid_filtering') else 'DISABLED'}",
                    "color": {"color": "#f43f5e" if not item.get("sid_filtering") else "#fbbf24"},
                    "intel_key": "Domain Trusts",
                })

            # Machine Account Quota
            elif "machine_account_quota" in item:
                add_node(item["domain"], "domain", sev)
                edges.append({
                    "from": "ANY DOMAIN USER",
                    "to": item["domain"].upper(),
                    "label": f"MAQ: {item['machine_account_quota']}",
                    "title": f"Finding: {title}\nUsers can create up to {item['machine_account_quota']} machine accounts.",
                    "color": {"color": "#fbbf24"},
                    "intel_key": "MachineAccountQuota",
                })

            # Pre-Windows 2000 Compatible Access
            elif "member" in item and "group" in item:
                m_type = "group" if "group" in item.get("member_type", "").lower() else "user"
                add_node(item["member"], m_type, sev)
                add_node(item["group"], "group", sev)
                edges.append({
                    "from": item["member"].upper(),
                    "to": item["group"].upper(),
                    "label": "MemberOf (Pre-W2K)",
                    "title": f"Finding: {title}\nMember of Pre-Windows 2000 Compatible Access.",
                    "color": {"color": "#fbbf24"},
                    "intel_key": "Pre-Windows 2000 Compatible Access",
                })

            # Constrained Delegation
            elif "delegation_targets" in item:
                add_node(item["name"], item.get("type", "user").lower(), sev)
                for dest in item["delegation_targets"]:
                    d_type = "computer" if "$" in dest or "/" in dest else "user"
                    add_node(dest, d_type, sev)
                    edges.append({
                        "from": item["name"].upper(),
                        "to": dest.upper(),
                        "label": "Constrained Delegation",
                        "title": f"Finding: {title}\nDelegated to target: {dest}",
                        "color": {"color": "#fbbf24"},
                        "intel_key": "AllowedToDelegate",
                    })

            # gMSA Password Readers
            elif "gmsa_account" in item:
                add_node(item["reader"], item.get("reader_type", "user").lower(), sev)
                add_node(item["gmsa_account"], "user", sev)
                edges.append({
                    "from": item["reader"].upper(),
                    "to": item["gmsa_account"].upper(),
                    "label": "Read gMSA Password",
                    "title": f"Finding: {title}\nCan read password for gMSA {item['gmsa_account']}",
                    "color": {"color": "#fbbf24"},
                    "intel_key": "ReadGMSAPassword",
                })

            # Self-Add to Group
            elif "principal" in item and "target_group" in item:
                p_type = item.get("principal_type", "user")
                add_node(item["principal"], p_type, sev)
                add_node(item["target_group"], "group", sev)
                edges.append({
                    "from": item["principal"].upper(),
                    "to": item["target_group"].upper(),
                    "label": f"Self-Add ({item.get('right')})",
                    "title": f"Finding: {title}\nCan add self to group via {item.get('right')}.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "Self-Add to Group Escalation",
                })

            # AS-REP Roast
            elif "name" in item and title == "AS-REP Roastable Users":
                add_node(item["name"], "user", sev)
                edges.append({
                    "from": "ANY ATTACKER",
                    "to": item["name"].upper(),
                    "label": "AS-REP Roastable",
                    "title": f"Finding: {title}\nPre-authentication is disabled.",
                    "color": {"color": "#f43f5e" if sev == "CRITICAL" else "#fbbf24"},
                    "intel_key": "ASRepRoastable",
                })

    nodes_list = list(nodes_registry.values())

    # Count Severities
    crit_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_count = sum(1 for f in findings if f.get("severity") == "HIGH")
    med_count = sum(1 for f in findings if f.get("severity") == "MEDIUM")

    # Build Attack Chains HTML
    paths_html = ""
    for idx, p in enumerate(attack_paths):
        cmd_steps = ""
        for s in p.get("steps", []):
            if "\n   " in s:
                title_line, cmd_line = s.split("\n   ", 1)
                # _esc(): title/command carry AD object names — escape them.
                cmd_steps += f"""
                <div class="step-box">
                    <p class="step-title">{_esc(title_line)}</p>
                    <div class="code-block">
                        <code>{_esc(cmd_line.strip())}</code>
                        <button class="copy-btn" onclick="copyText(this)">📋 Copy</button>
                    </div>
                </div>
                """
            else:
                cmd_steps += f'<p class="step-text">{_esc(s)}</p>'

        noise_label = p.get('opsec_label', 'MEDIUM')
        noise_class = "silent" if "SILENT" in noise_label else ("high" if "HIGH" in noise_label or "LOUD" in noise_label else "medium")
        
        paths_html += f"""
        <div class="card attack-path-card" id="path-card-{idx}">
            <div class="card-header">
                <span class="badge priority-badge p1">CRITICAL</span>
                <span class="badge opsec-badge {noise_class}">{_esc(noise_label)}</span>
                <h4>{_esc(p.get('name', ''))}</h4>
            </div>
            <p class="path-summary">{_esc(p.get('summary', ''))}</p>
            <div class="steps-container">
                {cmd_steps}
            </div>
            <p class="defender-note" style="margin-top:10px;"><strong>Tools:</strong> {_esc(', '.join(p.get('tools', [])))}</p>
        </div>
        """

    # Build recommendations details block with copy buttons
    rec_html = ""
    for r in recommendations:
        # priority is an int generated by build_recommendations (safe in the
        # class name); all free-text fields are _esc()'d — they embed AD names.
        _priority = r.get('priority', 3)
        rec_html += f"""
        <div class="card recommendation-card rank-{_priority}">
            <div class="card-header">
                <span class="badge priority-badge p{_priority}">P{_priority}</span>
                <h4>{_esc(r.get('title', ''))}</h4>
            </div>
            <p style="font-size:12px; color:var(--text-muted); margin-bottom:8px;"><strong>Impact:</strong> {_esc(r.get('action', ''))}</p>
            <div class="code-block">
                <span class="code-label">Primary Blueprint</span>
                <code>{_esc(r.get('command', ''))}</code>
                <button class="copy-btn" onclick="copyText(this)">📋 Copy</button>
            </div>
            {"<div class='code-block alt'><span class='code-label'>Alternative</span><code>" + _esc(r['alt_commands'][0]) + "</code><button class='copy-btn' onclick='copyText(this)'>📋 Copy</button></div>" if r.get('alt_commands') else ""}
            <p class="defender-note"><strong>🛡️ Defender Fix:</strong> {_esc(r.get('defender_action', 'N/A'))}</p>
        </div>
        """

    # COMPILE HTML TEMPLATE
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pharaohound Security Graph — {_esc(domain)}</title>
    
    <!-- Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    
    <!-- Vis.js network graph library -->
    <script type="text/javascript" src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>

    <style>
        :root {{
            --bg-base: #0b0f19;
            --bg-surface: #131b2e;
            --bg-card: #1e293b;
            --border-glass: rgba(255, 255, 255, 0.08);
            --border-hover: rgba(251, 191, 36, 0.4);
            
            --gold: #fbbf24;
            --gold-glow: rgba(251, 191, 36, 0.18);
            --red: #f43f5e;
            --orange: #f97316;
            --teal: #2dd4bf;
            --blue: #38bdf8;
            --purple: #c084fc;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --text-dim: #64748b;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background-color: var(--bg-base);
            color: var(--text-main);
            height: 100vh;
            overflow: hidden;
            display: flex;
            flex-direction: column;
        }}

        /* TOP NAVIGATION HEADER */
        .top-navbar {{
            height: 64px;
            background: linear-gradient(180deg, #131b2e 0%, rgba(19, 27, 46, 0.95) 100%);
            border-bottom: 1px solid var(--border-glass);
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 24px;
            z-index: 20;
            backdrop-filter: blur(12px);
        }}

        .brand-section {{
            display: flex;
            align-items: center;
            gap: 16px;
        }}
        .brand-title {{
            font-size: 20px;
            font-weight: 800;
            color: var(--gold);
            letter-spacing: 1px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .domain-tag {{
            background: rgba(251, 191, 36, 0.1);
            border: 1px solid rgba(251, 191, 36, 0.3);
            color: var(--gold);
            font-size: 12px;
            font-weight: 600;
            padding: 4px 12px;
            border-radius: 20px;
        }}

        .stats-strip {{
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .stat-pill {{
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 12px;
            font-weight: 600;
            padding: 6px 12px;
            border-radius: 8px;
            background: var(--bg-card);
            border: 1px solid var(--border-glass);
        }}
        .stat-pill.critical {{ color: var(--red); border-color: rgba(244, 63, 94, 0.3); }}
        .stat-pill.high {{ color: var(--orange); border-color: rgba(249, 115, 22, 0.3); }}
        .stat-pill.medium {{ color: var(--gold); border-color: rgba(251, 191, 36, 0.3); }}

        /* MAIN APP LAYOUT */
        .app-container {{
            flex: 1;
            display: flex;
            position: relative;
            overflow: hidden;
        }}

        /* SIDEBAR PANELS */
        #sidebar {{
            width: 440px;
            background: var(--bg-surface);
            border-right: 1px solid var(--border-glass);
            display: flex;
            flex-direction: column;
            z-index: 10;
            box-shadow: 6px 0 25px rgba(0,0,0,0.5);
        }}

        .sidebar-tabs {{
            display: flex;
            border-bottom: 1px solid var(--border-glass);
            background: #0f172a;
        }}
        .tab-btn {{
            flex: 1;
            padding: 14px 8px;
            font-size: 12px;
            font-weight: 600;
            color: var(--text-muted);
            background: transparent;
            border: none;
            border-bottom: 2px solid transparent;
            cursor: pointer;
            transition: all 0.2s ease;
        }}
        .tab-btn:hover {{
            color: var(--text-main);
        }}
        .tab-btn.active {{
            color: var(--gold);
            border-bottom-color: var(--gold);
            background: var(--bg-surface);
        }}

        .tab-content {{
            flex: 1;
            overflow-y: auto;
            padding: 20px;
            display: none;
        }}
        .tab-content.active {{
            display: block;
        }}

        /* SEARCH & FILTER BAR */
        .search-container {{
            margin-bottom: 16px;
            position: relative;
        }}
        .search-container input {{
            width: 100%;
            background: var(--bg-card);
            border: 1px solid var(--border-glass);
            border-radius: 8px;
            padding: 10px 14px 10px 36px;
            color: var(--text-main);
            font-size: 13px;
            transition: all 0.2s;
        }}
        .search-container input:focus {{
            outline: none;
            border-color: var(--gold);
            box-shadow: 0 0 12px var(--gold-glow);
        }}
        .search-icon {{
            position: absolute;
            left: 12px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-dim);
            font-size: 14px;
        }}
        .search-counter {{
            position: absolute;
            right: 12px;
            top: 50%;
            transform: translateY(-50%);
            font-size: 11px;
            color: var(--gold);
            font-weight: 600;
        }}

        .filter-pills {{
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            margin-bottom: 16px;
        }}
        .filter-chip {{
            font-size: 11px;
            font-weight: 600;
            padding: 4px 10px;
            border-radius: 6px;
            background: var(--bg-card);
            border: 1px solid var(--border-glass);
            color: var(--text-muted);
            cursor: pointer;
            transition: all 0.2s;
        }}
        .filter-chip.active {{
            background: var(--gold-glow);
            border-color: var(--gold);
            color: var(--gold);
        }}

        /* CARDS & PLAYBOOKS */
        .section-header {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1.5px;
            color: var(--text-dim);
            font-weight: 700;
            margin: 16px 0 12px 0;
        }}

        .card {{
            background: var(--bg-card);
            border: 1px solid var(--border-glass);
            border-radius: 10px;
            padding: 16px;
            margin-bottom: 14px;
            transition: all 0.2s ease;
        }}
        .card:hover {{
            border-color: var(--border-hover);
        }}

        .card-header {{
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 8px;
            flex-wrap: wrap;
        }}
        .card-header h4 {{
            font-size: 13px;
            font-weight: 700;
            color: var(--blue);
            flex: 1;
        }}

        .priority-badge {{
            font-size: 10px;
            font-weight: 800;
            padding: 2px 6px;
            border-radius: 4px;
        }}
        .priority-badge.p1 {{ background: var(--red); color: #fff; }}
        .priority-badge.p2 {{ background: var(--orange); color: #fff; }}
        .priority-badge.p3 {{ background: var(--gold); color: #000; }}

        .opsec-badge {{
            font-size: 10px;
            font-weight: 700;
            padding: 2px 6px;
            border-radius: 4px;
            border: 1px solid transparent;
        }}
        .opsec-badge.silent {{ background: rgba(45,212,191,0.15); color: var(--teal); border-color: rgba(45,212,191,0.3); }}
        .opsec-badge.medium {{ background: rgba(251,191,36,0.15); color: var(--gold); border-color: rgba(251,191,36,0.3); }}
        .opsec-badge.high {{ background: rgba(244,63,94,0.15); color: var(--red); border-color: rgba(244,63,94,0.3); }}

        .path-summary {{
            font-size: 12px;
            color: var(--text-muted);
            line-height: 1.4;
            margin-bottom: 10px;
        }}
        .step-box {{
            margin-bottom: 8px;
        }}
        .step-title {{
            font-size: 11px;
            color: var(--text-muted);
            margin-bottom: 2px;
        }}
        .step-text {{
            font-size: 11px;
            color: var(--text-dim);
            margin-bottom: 4px;
        }}

        .code-block {{
            position: relative;
            background: #0f172a;
            border: 1px solid var(--border-glass);
            border-radius: 6px;
            padding: 10px 52px 10px 12px;
            margin-top: 6px;
        }}
        .code-label {{
            font-size: 10px;
            text-transform: uppercase;
            color: var(--text-dim);
            display: block;
            margin-bottom: 4px;
        }}
        .code-block code {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            color: #fda4af;
            white-space: pre-wrap;
            word-break: break-all;
            display: block;
        }}
        .copy-btn {{
            position: absolute;
            top: 6px;
            right: 6px;
            background: rgba(255,255,255,0.06);
            border: 1px solid var(--border-glass);
            color: var(--text-muted);
            font-size: 10px;
            padding: 4px 8px;
            border-radius: 4px;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .copy-btn:hover {{
            background: var(--gold);
            color: #000;
        }}

        .defender-note {{
            font-size: 11px;
            color: var(--teal);
            margin-top: 8px;
            line-height: 1.4;
        }}

        .connection-list {{
            list-style: none;
            font-size: 11px;
            color: var(--text-muted);
        }}
        .connection-list li {{
            padding: 4px 0;
            border-bottom: 1px solid rgba(255,255,255,0.03);
            word-break: break-all;
        }}
        .relation-tag {{
            color: var(--gold);
            font-weight: 600;
        }}

        .action-btn {{
            flex: 1;
            background: var(--gold);
            color: #000;
            font-weight: 700;
            font-size: 11px;
            padding: 8px 12px;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .action-btn.secondary {{
            background: var(--bg-card);
            color: var(--text-muted);
            border: 1px solid var(--border-glass);
        }}
        .action-btn:hover {{
            opacity: 0.9;
            transform: translateY(-1px);
        }}

        /* GRAPH VIEW CONTAINER */
        #graph-container {{
            flex: 1;
            position: relative;
            background: var(--bg-base);
        }}
        #network {{
            width: 100%;
            height: 100%;
        }}

        /* FLOATING GRAPH CONTROLS */
        .controls-overlay {{
            position: absolute;
            top: 20px;
            right: 20px;
            display: flex;
            gap: 8px;
            z-index: 10;
            flex-wrap: wrap;
        }}
        .ctrl-btn {{
            background: rgba(30, 41, 59, 0.85);
            border: 1px solid var(--border-glass);
            color: var(--gold);
            font-weight: 600;
            font-size: 12px;
            padding: 8px 14px;
            border-radius: 8px;
            cursor: pointer;
            backdrop-filter: blur(8px);
            transition: all 0.2s;
        }}
        .ctrl-btn:hover, .ctrl-btn.active {{
            border-color: var(--gold);
            background: var(--gold-glow);
            box-shadow: 0 0 12px var(--gold-glow);
        }}

        /* LEGEND PANEL */
        #legend {{
            position: absolute;
            bottom: 20px;
            right: 20px;
            background: rgba(19, 27, 46, 0.9);
            border: 1px solid var(--border-glass);
            border-radius: 10px;
            padding: 16px;
            z-index: 5;
            backdrop-filter: blur(10px);
            min-width: 190px;
        }}
        #legend h4 {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--gold);
            margin-bottom: 10px;
        }}
        .legend-item {{
            display: flex;
            align-items: center;
            font-size: 11px;
            color: var(--text-muted);
            margin-bottom: 6px;
        }}
        .legend-dot {{
            width: 10px;
            height: 10px;
            border-radius: 50%;
            margin-right: 8px;
        }}

        /* LOADING OVERLAY */
        #loading-overlay {{
            position: absolute;
            top: 0; left: 0; width: 100%; height: 100%;
            background: var(--bg-base);
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            z-index: 100;
        }}

        /* CUSTOM SCROLLBAR */
        ::-webkit-scrollbar {{
            width: 6px;
        }}
        ::-webkit-scrollbar-track {{
            background: var(--bg-surface);
        }}
        ::-webkit-scrollbar-thumb {{
            background: rgba(255,255,255,0.15);
            border-radius: 3px;
        }}
        ::-webkit-scrollbar-thumb:hover {{
            background: var(--gold);
        }}
    </style>
</head>
<body>

    <!-- TOP HEADER NAVBAR -->
    <div class="top-navbar">
        <div class="brand-section">
            <div class="brand-title">☥ PHARAOHOUND</div>
            <span class="domain-tag">{_esc(domain)}</span>
        </div>

        <div class="stats-strip">
            <div class="stat-pill critical">▲ Critical: {crit_count}</div>
            <div class="stat-pill high">◆ High: {high_count}</div>
            <div class="stat-pill medium">● Medium: {med_count}</div>
            <div class="stat-pill">Nodes: {len(nodes_list)}</div>
            <div class="stat-pill">Edges: {len(edges)}</div>
        </div>
    </div>

    <!-- MAIN APP CONTAINER -->
    <div class="app-container">
        
        <!-- SIDEBAR -->
        <div id="sidebar">
            <div class="sidebar-tabs">
                <button class="tab-btn active" onclick="switchTab('tab-inspector', this)">Node Inspector</button>
                <button class="tab-btn" onclick="switchTab('tab-chains', this)">Attack Chains ({len(attack_paths)})</button>
                <button class="tab-btn" onclick="switchTab('tab-playbooks', this)">Playbooks ({len(recommendations)})</button>
            </div>

            <!-- TAB 1: INSPECTOR -->
            <div id="tab-inspector" class="tab-content active">
                <div class="search-container">
                    <span class="search-icon">🔍</span>
                    <input type="text" id="search-input" placeholder="Search Node (e.g. Administrator, DC)..." oninput="searchNode()">
                    <span id="search-counter" class="search-counter"></span>
                </div>

                <div class="section-header">Filter by Node Type</div>
                <div class="filter-pills">
                    <span class="filter-chip active" onclick="filterType('ALL', this)">All</span>
                    <span class="filter-chip" onclick="filterType('USER', this)">Users</span>
                    <span class="filter-chip" onclick="filterType('GROUP', this)">Groups</span>
                    <span class="filter-chip" onclick="filterType('COMPUTER', this)">Computers</span>
                    <span class="filter-chip" onclick="filterType('GPO', this)">GPOs</span>
                    <span class="filter-chip" onclick="filterType('DOMAIN', this)">Domains</span>
                </div>

                <div class="section-header">Selected Inspector Details</div>
                <div id="details-pane" class="card">
                    <h4 style="color: var(--gold);">Click a Node or Edge</h4>
                    <p style="font-size: 12px; color: var(--text-muted); margin-top: 6px; line-height: 1.5;">
                        Click on any node shape (AD object) or edge line (attack relationship) in the graph canvas to inspect permissions, abuse vectors, and remediation commands.
                    </p>
                </div>
            </div>

            <!-- TAB 2: ATTACK CHAINS -->
            <div id="tab-chains" class="tab-content">
                <div class="section-header">Chained Multi-Step Exploitation Vectors</div>
                {paths_html}
            </div>

            <!-- TAB 3: PLAYBOOKS -->
            <div id="tab-playbooks" class="tab-content">
                <div class="section-header">Prioritized Remediation Blueprints</div>
                {rec_html}
            </div>
        </div>

        <!-- GRAPH CANVAS -->
        <div id="graph-container">
            <div class="controls-overlay">
                <button class="ctrl-btn layout-btn active" id="btn-layout-force" onclick="setLayout('force')">Force Layout</button>
                <button class="ctrl-btn layout-btn" id="btn-layout-hier" onclick="setLayout('hierarchical')">Tree Layout</button>
                <button class="ctrl-btn" onclick="togglePhysics()">Toggle Physics</button>
                <button class="ctrl-btn" onclick="resetGraphView()">Zoom to Fit</button>
                <button class="ctrl-btn" onclick="exportCSV()">Export CSV</button>
            </div>

            <div id="network"></div>

            <div id="legend">
                <h4>Legend</h4>
                <div class="legend-item"><span class="legend-dot" style="background: #f43f5e;"></span> Domain Root</div>
                <div class="legend-item"><span class="legend-dot" style="background: #38bdf8;"></span> User Principal</div>
                <div class="legend-item"><span class="legend-dot" style="background: #2dd4bf;"></span> AD Group</div>
                <div class="legend-item"><span class="legend-dot" style="background: #c084fc;"></span> Computer Host</div>
                <div class="legend-item"><span class="legend-dot" style="background: #fbbf24;"></span> Group Policy (GPO)</div>
                <div class="legend-item"><span class="legend-dot" style="background: #f59e0b;"></span> Certificate Authority</div>
                <div class="legend-item"><span class="legend-dot" style="background: #22d3ee;"></span> Cert Template</div>
            </div>
        </div>

    </div>

    <!-- LOADING OVERLAY -->
    <div id="loading-overlay">
        <h2 style="color: var(--gold); margin-bottom: 16px; font-size: 20px;">Laying Out Security Graph…</h2>
        <div style="width: 320px; height: 6px; background: var(--bg-card); border-radius: 3px; overflow: hidden;">
            <div id="progress-bar" style="width: 0%; height: 100%; background: linear-gradient(90deg, var(--gold), var(--orange)); transition: width 0.2s;"></div>
        </div>
        <p id="progress-text" style="color: var(--text-muted); margin-top: 12px; font-size: 13px;">Initializing layout engine…</p>
    </div>

    <script type="text/javascript">
        // _safe_json() prevents a closing-script-tag breakout from any
        // AD-controlled string embedded here. The data is still raw (not
        // HTML-escaped), so esc() below MUST wrap it before any innerHTML use.
        const rawNodes = {_safe_json(nodes_list)};
        const rawEdges = {_safe_json(edges)};
        const EDGE_INTELLIGENCE = {_safe_json(EDGE_INTELLIGENCE)};

        // Client-side HTML escaper for all raw AD data headed for innerHTML.
        function esc(s) {{
            return String(s == null ? '' : s)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }}

        const nodes = new vis.DataSet(rawNodes.map(n => ({{
            id: n.id,
            label: n.label,
            title: `Name: ${{esc(n.full_name)}}\\nType: ${{esc(n.type)}}\\nSeverity: ${{esc(n.severity)}}`,
            shape: n.shape,
            color: {{
                background: n.color,
                border: '#0b0f19',
                highlight: {{ background: '#fbbf24', border: '#ffffff' }},
                hover: {{ background: n.color, border: '#fbbf24' }}
            }},
            font: {{
                color: '#f8fafc',
                size: 11,
                face: 'Inter, sans-serif',
                background: 'rgba(15, 23, 42, 0.85)',
                strokeWidth: 3,
                strokeColor: '#0b0f19'
            }},
            type: n.type,
            full_name: n.full_name
        }})));

        const edges = new vis.DataSet(rawEdges.map((e, index) => ({{
            id: `edge_${{index}}`,
            from: e.from,
            to: e.to,
            label: e.label,
            color: e.color || {{ color: '#fbbf24' }},
            font: {{
                color: '#fbbf24',
                size: 10,
                face: 'Inter, sans-serif',
                background: 'rgba(15, 23, 42, 0.85)',
                strokeWidth: 2,
                strokeColor: '#0b0f19',
                align: 'horizontal'
            }},
            arrows: {{ to: {{ enabled: true, scaleFactor: 0.7 }} }},
            width: e.color && e.color.color === "#f43f5e" ? 2.5 : 1.5,
            _label: e.label,
            intel_key: e.intel_key,
            title: esc(e.title)
        }})));

        const container = document.getElementById('network');
        const data = {{ nodes: nodes, edges: edges }};

        const forceOptions = {{
            nodes: {{ size: 24, shadow: true }},
            edges: {{ smooth: {{ type: 'curvedCW', roundness: 0.2 }} }},
            physics: {{
                enabled: true,
                solver: 'forceAtlas2Based',
                forceAtlas2Based: {{
                    gravitationalConstant: -100,
                    centralGravity: 0.015,
                    springLength: 220,
                    springConstant: 0.08,
                    damping: 0.4,
                    avoidOverlap: 1.0
                }},
                barnesHut: {{
                    gravitationalConstant: -18000,
                    centralGravity: 0.02,
                    springLength: 220,
                    springConstant: 0.04,
                    damping: 0.09,
                    avoidOverlap: 1.0
                }},
                stabilization: {{ enabled: true, iterations: 300 }}
            }},
            layout: {{ hierarchical: {{ enabled: false }} }},
            interaction: {{ hover: true, tooltipDelay: 100, hideEdgesOnDrag: false }}
        }};

        const hierOptions = {{
            nodes: {{ size: 24, shadow: true }},
            edges: {{ smooth: {{ type: 'cubicBezier', forceDirection: 'horizontal', roundness: 0.4 }} }},
            physics: {{ enabled: false }},
            layout: {{
                hierarchical: {{
                    enabled: true,
                    direction: 'LR',
                    sortMethod: 'directed',
                    levelSeparation: 240,
                    nodeSpacing: 160,
                    treeSpacing: 200,
                    blockShifting: true,
                    edgeMinimization: true,
                    parentCentralization: true
                }}
            }},
            interaction: {{ hover: true, tooltipDelay: 100 }}
        }};

        let network = new vis.Network(container, data, forceOptions);
        let physOn = true;

        // Progress bar
        network.on('stabilizationProgress', function(params) {{
            const pct = Math.round((params.iterations / params.total) * 100);
            document.getElementById('progress-bar').style.width = pct + '%';
            document.getElementById('progress-text').textContent = `Laying out graph… ${{pct}}%`;
        }});

        network.once('stabilizationIterationsDone', function() {{
            document.getElementById('loading-overlay').style.display = 'none';
        }});

        function setLayout(mode) {{
            document.querySelectorAll('.layout-btn').forEach(b => b.classList.remove('active'));
            if (mode === 'hierarchical') {{
                document.getElementById('btn-layout-hier').classList.add('active');
                network.setOptions(hierOptions);
            }} else {{
                document.getElementById('btn-layout-force').classList.add('active');
                network.setOptions(forceOptions);
            }}
            network.fit({{ animation: {{ duration: 500 }} }});
        }}

        // Click Inspection
        network.on('click', function(params) {{
            const pane = document.getElementById('details-pane');
            if (params.nodes.length > 0) {{
                const nodeId = params.nodes[0];
                const n = rawNodes.find(item => item.id === nodeId);
                const inbound = rawEdges.filter(e => e.to === nodeId);
                const outbound = rawEdges.filter(e => e.from === nodeId);

                // esc() every raw AD name before it enters innerHTML (DOM-XSS).
                let inHtml = inbound.map(e => `<li><span class="relation-tag">${{esc(e.label)}}</span> from <strong>${{esc(e.from)}}</strong></li>`).join('') || '<li style="color:var(--text-dim);">None</li>';
                let outHtml = outbound.map(e => `<li><span class="relation-tag">${{esc(e.label)}}</span> to <strong>${{esc(e.to)}}</strong></li>`).join('') || '<li style="color:var(--text-dim);">None</li>';

                pane.innerHTML = `
                    <div style="border-bottom: 1px solid var(--border-glass); padding-bottom: 12px; margin-bottom: 12px;">
                        <span class="badge priority-badge p2">${{esc(n ? n.type : 'OBJECT')}}</span>
                        <h3 style="color: var(--gold); margin-top:6px; word-break: break-all; font-size:15px;">${{esc(n ? n.full_name : nodeId)}}</h3>
                        <p style="font-size: 11px; color: var(--text-dim); margin-top: 4px;">ID: ${{esc(nodeId)}}</p>
                    </div>

                    <div style="margin-bottom: 12px;">
                        <h5 style="color: var(--blue); font-size: 12px; margin-bottom: 6px;">Incoming Attack Vectors (${{inbound.length}})</h5>
                        <ul class="connection-list">${{inHtml}}</ul>
                    </div>

                    <div style="margin-bottom: 12px;">
                        <h5 style="color: var(--teal); font-size: 12px; margin-bottom: 6px;">Outgoing Exploits (${{outbound.length}})</h5>
                        <ul class="connection-list">${{outHtml}}</ul>
                    </div>

                    <div style="display: flex; gap: 8px; margin-top: 16px;">
                        <button class="action-btn" id="btn-focus-node">🎯 Focus</button>
                        <button class="action-btn" id="btn-isolate-node">🔍 Isolate</button>
                        <button class="action-btn secondary" onclick="resetGraphView()">🔄 Reset</button>
                    </div>
                `;
                // Wire Focus/Isolate via listeners (not inline onclick) so the
                // node id — an AD name — can never break out of an attribute.
                const _bf = document.getElementById('btn-focus-node');
                const _bi = document.getElementById('btn-isolate-node');
                if (_bf) _bf.addEventListener('click', () => focusNode(nodeId));
                if (_bi) _bi.addEventListener('click', () => isolateNode(nodeId));
            }} else if (params.edges.length > 0) {{
                const e = rawEdges.find((item, i) => `edge_${{i}}` === params.edges[0]);
                if (e) {{
                    const src = rawNodes.find(n => n.id === e.from);
                    const dst = rawNodes.find(n => n.id === e.to);
                    const intel = EDGE_INTELLIGENCE[e.intel_key] || {{}};
                    const cmdList = intel.playbooks ? (intel.playbooks[dst ? dst.type.toLowerCase() : 'user'] || intel.playbooks['group'] || intel.playbooks['computer'] || []) : [];
                    
                    // esc() every interpolated value — command strings carry
                    // interpolated AD names, and from/to are raw node ids.
                    let pbHtml = "";
                    if (cmdList.length > 0) {{
                        pbHtml = cmdList.map(cmd => {{
                            return `<div class="code-block"><code>${{esc(cmd)}}</code><button class="copy-btn" onclick="copyText(this)">📋 Copy</button></div>`;
                        }}).join('');
                    }}

                    pane.innerHTML = `
                        <div style="border-bottom: 1px solid var(--border-glass); padding-bottom: 12px; margin-bottom: 12px;">
                            <span class="badge priority-badge p1">ATTACK RELATION</span>
                            <h3 style="color: var(--gold); margin-top:6px; font-size:15px;">${{esc(e.label || 'Control Right')}}</h3>
                            <p style="font-size:12px; color:var(--text-muted); margin-top:4px;">
                                <strong>From:</strong> ${{esc(src ? src.full_name : e.from)}}<br>
                                <strong>To:</strong> ${{esc(dst ? dst.full_name : e.to)}}
                            </p>
                        </div>

                        ${{intel.short ? `<p style="font-size:12px; color:var(--gold); margin-bottom:10px;"><strong>Summary:</strong> ${{esc(intel.short)}}</p>` : ''}}
                        ${{intel.eli5 ? `<div style="background:#0f172a; padding:10px; border-radius:6px; border:1px solid var(--border-glass); margin-bottom:12px;"><strong style="color:var(--purple); font-size:11px;">ELI5 Explanation:</strong><p style="font-size:11px; margin-top:4px; line-height:1.4; color:var(--text-main);">${{esc(intel.eli5)}}</p></div>` : ''}}

                        ${{pbHtml ? `<div style="margin-bottom:12px;"><h5 style="color:var(--blue); font-size:12px; margin-bottom:6px;">Playbook Commands</h5>${{pbHtml}}</div>` : ''}}

                        ${{intel.remediation ? `<div style="background:rgba(45,212,191,0.08); padding:10px; border-radius:6px; border:1px solid rgba(45,212,191,0.3);"><strong style="color:var(--teal); font-size:11px;">🛡️ Defender Fix:</strong><p style="font-size:11px; margin-top:4px; line-height:1.4; color:var(--text-main);">${{esc(intel.remediation)}}</p></div>` : ''}}
                    `;
                }}
            }}
        }});

        // Search & Filtering
        function searchNode() {{
            const q = document.getElementById('search-input').value.trim().toUpperCase();
            const counter = document.getElementById('search-counter');
            if (!q) {{
                resetGraphView();
                if (counter) counter.textContent = '';
                return;
            }}

            const matches = rawNodes.filter(n => n.label.toUpperCase().includes(q) || n.full_name.toUpperCase().includes(q) || n.id.includes(q));
            if (counter) counter.textContent = `${{matches.length}} found`;

            const matchIds = new Set(matches.map(m => m.id));
            nodes.update(rawNodes.map(n => ({{
                id: n.id,
                color: matchIds.has(n.id) 
                    ? {{ background: '#fbbf24', border: '#ffffff' }}
                    : {{ background: 'rgba(51, 65, 85, 0.4)', border: 'rgba(51, 65, 85, 0.4)' }}
            }})));

            if (matches.length > 0) {{
                network.focus(matches[0].id, {{ scale: 1.2, animation: {{ duration: 400 }} }});
                network.selectNodes([matches[0].id]);
            }}
        }}

        function filterType(type, element) {{
            document.querySelectorAll('.filter-chip').forEach(el => el.classList.remove('active'));
            element.classList.add('active');

            if (type === 'ALL') {{
                nodes.update(rawNodes.map(n => ({{ id: n.id, hidden: false }})));
            }} else {{
                nodes.update(rawNodes.map(n => ({{ id: n.id, hidden: n.type !== type }})));
            }}
        }}

        function switchTab(tabId, btn) {{
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById(tabId).classList.add('active');
        }}

        function focusNode(nodeId) {{
            network.focus(nodeId, {{ scale: 1.4, animation: {{ duration: 500 }} }});
            network.selectNodes([nodeId]);
        }}

        function isolateNode(nodeId) {{
            const connEdges = rawEdges.filter(e => e.from === nodeId || e.to === nodeId);
            const connNodeIds = new Set([nodeId, ...connEdges.map(e => e.from), ...connEdges.map(e => e.to)]);

            nodes.update(rawNodes.map(n => ({{ id: n.id, hidden: !connNodeIds.has(n.id) }})));
            edges.update(rawEdges.map((e, idx) => ({{ id: `edge_${{idx}}`, hidden: !(e.from === nodeId || e.to === nodeId) }})));
        }}

        function resetGraphView() {{
            nodes.update(rawNodes.map(n => ({{
                id: n.id,
                hidden: false,
                color: {{
                    background: n.color,
                    border: '#0b0f19',
                    highlight: {{ background: '#fbbf24', border: '#ffffff' }},
                    hover: {{ background: n.color, border: '#fbbf24' }}
                }}
            }})));
            edges.update(rawEdges.map((e, idx) => ({{ id: `edge_${{idx}}`, hidden: false }})));
            network.fit({{ animation: {{ duration: 500 }} }});
        }}

        function togglePhysics() {{
            physOn = !physOn;
            network.setOptions({{ physics: {{ enabled: physOn }} }});
        }}

        function copyText(btn, text) {{
            const codeEl = btn.parentElement ? btn.parentElement.querySelector('code') : null;
            const val = text || (codeEl ? codeEl.textContent : (btn.previousElementSibling ? btn.previousElementSibling.textContent : ''));
            if (val) {{
                navigator.clipboard.writeText(val);
                const orig = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(() => btn.textContent = orig, 1500);
            }}
        }}

        function exportCSV() {{
            let csv = "data:text/csv;charset=utf-8,Type,From,To,Label\\n";
            rawEdges.forEach(e => csv += `Edge,"${{e.from}}","${{e.to}}","${{e.label || 'Control'}}"\\n`);
            const a = document.createElement('a');
            a.href = encodeURI(csv);
            a.download = "pharaohound_attack_graph.csv";
            a.click();
        }}
    </script>
</body>
</html>
"""

    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html_content)
    return filepath
