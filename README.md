<div align="center">

# ☥ Pharaohound

**Active Directory collection, analysis, and attack-path mapping — from a single CLI.**

[![Python](https://img.shields.io/badge/python-3.8+-3776AB.svg?logo=python&logoColor=white)](https://www.python.org)
[![Version](https://img.shields.io/badge/version-2.0.5-gold.svg)](https://github.com/Asbawy/pharaohound/releases)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Focus](https://img.shields.io/badge/focus-Active%20Directory%20%26%20Entra%20ID-teal.svg)](#)

</div>

Pharaohound is a lightweight, CLI-first framework for Active Directory security assessments. It
collects AD data directly over LDAP, runs 30+ automated analyzers, maps the findings into ranked
attack paths, and produces copy‑paste remediation and exploitation playbooks — without Neo4j, a
GUI, or a separate collector. It is built for penetration testers, red teamers, and CTF players who
need fast, actionable triage.

> [!WARNING]
> **Authorized use only.** Pharaohound is an offensive security tool that enumerates and can modify
> Active Directory objects. Use it exclusively against systems you own or are explicitly authorized
> to test in writing. You are solely responsible for complying with all applicable laws and the
> terms of your engagement. See [Responsible Use](#responsible-use).

---

## Contents

- [Why Pharaohound](#why-pharaohound)
- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [Interactive shell](#interactive-shell)
  - [Command-line flags](#command-line-flags)
  - [Data collection](#data-collection)
- [Exploring the directory](#exploring-the-directory)
- [Analyzers](#analyzers)
- [Exploitation modules](#exploitation-modules)
- [Playbook variables & evasion](#playbook-variables--evasion)
- [Reporting](#reporting)
- [Compatibility](#compatibility)
- [Dependencies](#dependencies)
- [Project layout](#project-layout)
- [Responsible use](#responsible-use)
- [Contributing](#contributing)
- [License](#license)

---

## Why Pharaohound

Pharaohound is designed as a **first-response triage tool** that complements — not replaces —
BloodHound. In time-boxed pentests and CTFs, standing up Neo4j and the BloodHound GUI, uploading
archives, and waiting for graph rendering is slow and resource-heavy. Pharaohound streams raw JSON
with parallel ingestion, surfaces high-signal paths immediately, and hands you the exact commands
to exploit them.

| | BloodHound (Neo4j + GUI) | Pharaohound |
|---|---|---|
| Data collection | Separate tools (SharpHound, bloodhound-python) | Built-in LDAP collector |
| Startup | Java/Neo4j + Electron GUI | CLI, near-instant |
| Memory footprint | GBs of RAM | Flat (streaming parser) |
| Output | Relationship visualization | Ranked paths **plus** copy‑paste commands |
| Workflow | Manual, GUI-driven | Scripted `collect → analyze → explore` shell |
| Multi-hop graph queries | Full interactive graph | Simpler Vis.js HTML export |

For complex, multi-hop graph queries, export your data and continue in the BloodHound GUI.

---

## Features

**Data collection**
- Built-in LDAP collector for users, groups, computers, domains, GPOs, OUs, containers, and AD CS
  objects.
- Authentication via NTLM, Kerberos (ccache/TGT), pass-the-hash, or simple bind, with an automatic
  NTLM→Kerberos fallback.
- Output as SharpHound-style JSON (individual files or a ZIP archive).

**Analysis engine**
- Streaming JSON ingestion with `ijson` (flat memory on multi-gigabyte collections) and a parallel
  loader; falls back to a pure-Python reader when `ijson` is unavailable.
- 30+ analyzers spanning Kerberos attacks, delegation, AD CS (ESC1–ESC13), Azure/Entra ID, GPO and
  ACL abuse, trusts, and hygiene checks.
- OpSec-aware path scoring that ranks attack paths by their likely detection footprint (Event IDs).

**Workflow & tooling**
- Interactive framework shell with stateful variables, tab completion, and command history.
- Reachability analysis that filters findings and paths to what is exploitable from a given
  foothold.
- Variable interpolation (`--vars`) and an optional evasion mode (`--evasion`) for playbook commands.
- "Noob" mode (`--noob`) that translates findings into plain-English, step-by-step guidance.
- Console, text, and interactive HTML (Vis.js) reports.

---

## Installation

Requires Python 3.8 or newer.

```bash
# Recommended: isolated CLI install
pipx install .

# Or a standard pip install
pip install .

# Or run from the repository without installing
python pharaohound.py <directory_with_bloodhound_jsons>
```

Core dependencies (`ijson`, `rich`, `ldap3`, `dnspython`, `impacket`) are declared in
`pyproject.toml` and installed automatically. `ldap3` is required for data collection; `impacket`
is used for the Kerberos authentication fallback.

After installation, the `pharaohound` command is available on your `PATH`:

```bash
pharaohound            # interactive shell
pharaohound <dir>      # analyze an existing collection
python -m pharaohound  # equivalent module invocation
```

---

## Quick start

```bash
# 1. Collect AD data over LDAP and analyze it in one step
pharaohound collect -t 10.10.10.10 -u jsmith -p 'P@ssw0rd!' -d CORP.LOCAL --analyze

# 2. Or analyze an existing SharpHound/BloodHound collection
pharaohound ./loot/bloodhound_data/ --all --output ./reports/

# 3. Or drive everything from the interactive shell
pharaohound
```

---

## Usage

Pharaohound has three entry points:

| Mode | Command | Purpose |
|---|---|---|
| Interactive shell | `pharaohound` | Full `collect → load → analyze → explore` workflow |
| Data collection | `pharaohound collect -t … -u … -p … -d …` | One-shot LDAP collection to JSON |
| Direct analysis | `pharaohound <dir> --all` | Parse an existing collection and run all analyzers |

### Interactive shell

Launch with `pharaohound` (no arguments). Available commands:

| Command | Category | Description |
|---|---|---|
| `collect` | Collection | Start AD data collection (interactive prompts or inline args) |
| `load <dir>` | Loading | Load BloodHound JSON files from a directory or ZIP |
| `analyze` | Analysis | Run all analyzers on the loaded data |
| `set <key> <value>` | Variables | Set a framework variable (e.g. `set target 10.10.10.10`) |
| `unset <key>` | Variables | Remove a framework variable |
| `options` | Variables | Show all current variable settings |
| `nodes [type]` | Exploration | List loaded AD objects, optionally filtered by type |
| `find <name>` | Exploration | Search for a node by partial, case-insensitive name |
| `info <name>` | Exploration | Show a node's properties, flags, and ACEs |
| `stats` | Exploration | Show domain statistics |
| `paths` | Attack | List discovered attack paths with OpSec ratings |
| `path <n>` | Attack | Show the detailed steps for one attack path |
| `recs` | Attack | Show prioritized recommendations with commands |
| `commands <edge>` | Attack | Show exploitation playbooks for a BloodHound edge |
| `edges` | Attack | List known edge types with intelligence entries |
| `modules` | Exploitation | List available auto-exploitation modules |
| `exploit <module>` | Exploitation | Run an exploitation module against a target |
| `compromised [sub]` | Reachability | Manage footholds (`add`, `remove`, `list`, `clear`) |
| `export <fmt> [path]` | Reporting | Export a report (`text`, `html`, or `both`) |
| `save` / `restore` / `sessions` | Session | Save, restore, and list session state |
| `status` / `banner` / `clear` / `history` | Utility | Framework status and shell utilities |
| `help` | Utility | Show all commands |
| `exit` / `quit` | Utility | Exit the framework |

### Command-line flags

**Analysis**

| Flag | Description |
|---|---|
| `directory` | Folder (or ZIP) containing SharpHound/BloodHound `.json` collections |
| `-o`, `--output` | Output directory for reports (default: `.`) |
| `--format` | Report format: `text`, `html`, `both`, `console-only` (default: `both`) |
| `--user` | Compromised user (`USER@DOMAIN`); may be repeated |
| `--all` | Full unfiltered scan (skip user selection) |
| `--workers` | Parallel ingestion worker count |
| `--list-analyzers` / `--list-modules` | List analyzers / modules and exit |
| `--noob` | Simplified, jargon-free output |
| `--evasion` | Prepend AMSI/ETW bypass payloads to PowerShell playbooks |
| `--vars <file>` | JSON file for playbook variable interpolation |
| `--shell` | Drop into the interactive shell after analysis |
| `--no-color` / `--no-rich` | Disable ANSI colors / Rich tables |

**Collection** (`pharaohound collect`)

| Flag | Description |
|---|---|
| `-t`, `--target` | Target Domain Controller IP or hostname (required) |
| `-u`, `--user` | Username for authentication (required) |
| `-p`, `--pass` | Password for authentication |
| `-H`, `--hash` | NTLM hash for pass-the-hash (`LM:NT` or bare NT) |
| `-d`, `--domain` | Domain name, e.g. `CORP.LOCAL` (required) |
| `--auth` | Auth method: `ntlm` (default), `simple`, `kerberos` |
| `--dns-server` | Custom DNS server IP |
| `-o`, `--output` | Output directory (default: `.`) |
| `--method` | `All`, `Default`, `DCOnly`, `ObjectProps`, `Trusts`, `Container`, `CertServices`, `ACL` |
| `--no-zip` | Save individual JSON files instead of a ZIP |
| `--secure` | Use LDAPS (SSL/TLS) |
| `--analyze` | Analyze automatically after collection |

### Data collection

```bash
# Full collection with NTLM auth
pharaohound collect -t 10.10.10.10 -u jsmith -p 'P@ssw0rd!' -d CORP.LOCAL --method All -o ./loot/

# Fast DC-only collection
pharaohound collect -t 10.10.10.10 -u admin -p pass -d CORP.LOCAL --method DCOnly

# Certificate Services only
pharaohound collect -t 10.10.10.10 -u admin -p pass -d CORP.LOCAL --method CertServices

# Pass-the-hash over Kerberos
pharaohound collect -t 10.10.10.10 -u admin -H :31d6cfe0d16ae931b73c59d7e0c089c0 -d CORP.LOCAL

# LDAPS with a custom DNS server, then auto-analyze
pharaohound collect -t 10.10.10.10 -u admin -p pass -d CORP.LOCAL --secure --dns-server 10.10.10.10 --analyze
```

**Collection methods**

| Method | Objects collected |
|---|---|
| `All` | Users, Groups, Computers, Domains, GPOs, OUs, Containers, CAs, CertTemplates, ACLs |
| `Default` | Users, Groups, Computers, Domains, GPOs, OUs, Containers |
| `DCOnly` | Users, Groups, Computers, Domains |
| `ObjectProps` | Users, Groups, Computers |
| `Trusts` | Domains (with trust enumeration) |
| `Container` | OUs, Containers, GPOs |
| `CertServices` | CAs, CertTemplates |
| `ACL` | Security-descriptor (DACL) parsing |

---

## Exploring the directory

Once data is loaded, explore the environment directly from the shell — no GUI required.

```text
☥ pharaohound (SUPPORT.HTB) ✓> nodes group
  Objects (49):
      1. [group] Account Operators@SUPPORT.HTB (ADMIN, HIGH-VALUE)
      2. [group] Administrators@SUPPORT.HTB (ADMIN, HIGH-VALUE)
      3. [group] Backup Operators@SUPPORT.HTB (ADMIN, HIGH-VALUE)
      ...

☥ pharaohound (SUPPORT.HTB) ✓> find admin
  Matches:
    - [user]  Administrator@SUPPORT.HTB (ADMIN)
    - [group] Domain Admins@SUPPORT.HTB (ADMIN, HIGH-VALUE)
    - [group] Enterprise Admins@SUPPORT.HTB (ADMIN, HIGH-VALUE)

☥ pharaohound (SUPPORT.HTB) ✓> info SUPPORT-DC.SUPPORT.HTB
  Name: SUPPORT-DC.SUPPORT.HTB
  Type: COMPUTER   OS: Windows Server 2019 Standard   Enabled: True
  Inbound ACEs (12):
    - SHARED SUPPORT ACCOUNTS@SUPPORT.HTB holds GenericAll
    - ENTERPRISE ADMINS@SUPPORT.HTB holds GenericAll
    ...
```

**Reachability analysis.** Tell the framework which account(s) you control; it computes the
transitive closure and filters findings and paths to what is actually exploitable from that
position.

```text
☥ pharaohound (SUPPORT.HTB)> compromised add support
  [✓] Marked support as compromised. Run `analyze` to recalculate reachable paths.
```

**Sessions.** `save`, `restore`, and `sessions` persist and reload your working state (variables,
footholds, findings, paths, and recommendations) under `~/.pharaohound/sessions/`.

---

## Analyzers

Pharaohound ships 30+ analyzers. Highlights:

**Kerberos & authentication** — Kerberoastable and AS-REP-roastable accounts, targeted
Kerberoasting, and Golden/Silver ticket exposure.

**Delegation** — unconstrained and constrained delegation, and gMSA password readers.

**AD CS (ESC1–ESC13)** — enrollee-supplies-subject, Any-Purpose EKU, enrollment-agent
impersonation, template/PKI write permissions, `EDITF_ATTRIBUTESUBJECTALTNAME2`, ManageCA/Cert
abuse, NTLM relay, weak subject mapping, and related certificate misconfigurations.

**ACL & Group Policy** — dangerous ACLs (`GenericAll`, `WriteDacl`, `WriteOwner`,
`ForceChangePassword`, …), GPO abuse, self-add-to-group, and high-value group membership.

**Domain & trust** — external/forest trust issues, SID-history abuse, and machine-account-quota
(RBCD viability).

**Azure / Entra ID** — hybrid sync takeover, AppRole/owner abuse, Seamless SSO, and PRT-related
paths.

**Infrastructure & hygiene** — SCCM/WSUS/Exchange abuse paths, LAPS/GPP exposure, outdated operating
systems, password-policy weaknesses, and honeytoken detection.

Run `pharaohound --list-analyzers` to see the full set.

---

## Exploitation modules

Pharaohound includes a modular exploitation engine (14 modules) that maps BloodHound edges to live
AD attacks, runnable from the shell via `exploit <module>`. Each module provides a configurable
options system, prerequisite checks, the exploitation step, optional rollback, and structured
output.

| Module | BloodHound edge | Severity | Technique |
|---|---|---|---|
| `DCSync` | DCSync | Critical | Credential dump via AD replication |
| `GetChanges` | GetChanges/All | Critical | Targeted DRSUAPI replication |
| `GenericAll` | GenericAll | Critical | Multi-technique dispatcher |
| `GenericWrite` | GenericWrite | High | SPN hijack, RBCD, script path, group self-add |
| `WriteOwner` | WriteOwner | High | Ownership takeover → DACL modification |
| `WriteDacl` | WriteDacl | High | Arbitrary ACE injection |
| `Owns` | Owns | High | Owner-privilege DACL manipulation |
| `ForceChangePassword` | ForceChangePassword | High | LDAP / SAMR password reset |
| `AddMembers` | AddMembers | High | Inject a principal into a group |
| `AddSelf` | AddSelf | High | Self-enrollment into a group |
| `MemberOf` | MemberOf | High | Group membership analysis + injection |
| `AllExtendedRights` | AllExtendedRights | High | Auto-detect → reset / RBCD / gMSA read |
| `ReadGMSAPassword` | ReadGMSAPassword | High | Extract gMSA credentials |
| `Contains` | Contains | Medium | OU/container object manipulation |

> [!CAUTION]
> Exploitation modules make **real changes** to Active Directory (password resets, group
> membership, ACL edits). Run them only within an authorized engagement, keep a record of every
> change, and use `rollback` where supported to restore the prior state.

New modules are discovered automatically — drop a `pharaohound/modules/<name>.py` file that
subclasses `ExploitModule` and it becomes available at runtime.

---

## Playbook variables & evasion

Supply a JSON variables file to replace command placeholders (`<DC_IP>`, `<PASSWORD>`,
`<TARGET_USER>`, …) so playbooks are copy‑paste ready:

```json
{
  "domain_controller": "10.10.10.10",
  "dc_hostname": "DC01.CORP.LOCAL",
  "compromised_password": "Password123!",
  "target_user": "Administrator"
}
```

```bash
pharaohound ./loot --all --vars vars.json             # interpolate placeholders
pharaohound ./loot --all --vars vars.json --evasion   # also prepend AMSI/ETW bypasses to PS playbooks
```

In the interactive shell, variables set with `set` are reused automatically by the collector and by
every generated command.

---

## Reporting

Pharaohound produces three report formats:

- **Console** — Rich tables and panels (ASCII fallback with `--no-rich`).
- **Text** — a plain-text summary for notes and tickets.
- **HTML** — a self-contained interactive Vis.js graph with node/edge inspection, searchable
  topology, attack-path chains, and copyable playbooks.

```bash
pharaohound ./loot --all --format html -o ./reports/
```

---

## Compatibility

Pharaohound reads SharpHound/BloodHound JSON collections and writes SharpHound-style JSON (with
`meta` blocks) that its own engine ingests. Field-name conventions vary across SharpHound/BloodHound
versions; if an analyzer returns no data on a third-party collection, confirm the collection's
schema version. For full multi-hop graph queries, import your data into the BloodHound GUI.

---

## Dependencies

| Package | Role | Notes |
|---|---|---|
| `ijson>=3.1` | Streaming JSON parser | Falls back to a built-in reader if absent |
| `rich>=13.0` | Console tables/panels | ASCII fallback with `--no-rich` |
| `ldap3>=2.9` | LDAP client | Required for `collect` |
| `dnspython>=2.3` | DNS resolution | Enables `--dns-server` and SRV lookups |
| `impacket>=0.11` | Kerberos TGT / PtH | Used by the auth fallback and some modules |

---

## Project layout

```text
pharaohound/
├── cli.py                 # CLI parsing, subcommands, analysis pipeline
├── shell.py               # Interactive framework shell (primary interface)
├── parsers.py             # Streaming, parallel JSON ingestion
├── models.py              # AD/Azure object models and the ObjectStore
├── graph.py               # Graph traversal and ACL-closure helpers
├── reachability.py        # Foothold reachability filtering
├── attack_paths.py        # Attack-path construction and OpSec scoring
├── recommendations.py     # Prioritized remediation/exploitation guidance
├── intelligence.py        # Per-edge explanations and playbook templates
├── tactical.py            # Variable interpolation + evasion engine
├── noob.py                # Plain-English simplification mode
├── collector/             # LDAP collection engine (client, enumerators, output)
├── analyzers/             # 30+ auto-discovered analyzer plugins
├── modules/               # 14 auto-discovered exploitation modules
└── reporters/             # Console, text, and HTML reporters
```

---

## Responsible use

Pharaohound is intended for lawful, authorized security testing and education only — for example
penetration tests with a signed scope, red-team engagements, CTF competitions, and lab research.
Running it against systems without explicit authorization may be illegal. The authors accept no
liability for misuse or for any damage caused by this software. By using Pharaohound you agree to
use it responsibly and within the bounds of the law and your engagement rules.

---

## Contributing

Issues and pull requests are welcome. The analyzer and module registries auto-discover new plugins,
so adding a check or technique is a single-file drop-in — see `analyzers/base.py` and
`modules/base.py` for the interfaces. Please keep contributions focused and include a clear
description of the behavior and the data shape they rely on.

---

## License

Released under the [MIT License](LICENSE).

## Author

**Asbawy** — [@Asbawy](https://github.com/Asbawy)
