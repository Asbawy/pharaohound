#!/usr/bin/env python3
"""
targeted_kerberoast.py — Targeted Kerberoasting Analyzer.

Detects non-SPN user accounts over which low-privilege principals or attackers hold
control ACLs (GenericAll, GenericWrite, WriteProperty on ServicePrincipalName/spn).
These accounts can be targeted by an attacker to write a custom SPN and request a
Kerberos TGT ticket for offline cracking (Targeted Kerberoasting).
"""

from __future__ import annotations
from typing import Optional, Dict, Any, List

from .base import BaseAnalyzer, Finding
from ..models import ObjectStore
from ..theme import Severity


SPN_WRITE_RIGHTS = {
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "WriteProperty",
}


class TargetedKerberoastAnalyzer(BaseAnalyzer):
    name = "targeted_kerberoastable"
    description = "Detect user accounts vulnerable to Targeted Kerberoasting via write permissions"

    def analyze(self, store: ObjectStore) -> Optional[Finding]:
        data: List[Dict[str, Any]] = []

        for target_user in store.iter_by_type("user"):
            if not target_user.enabled:
                continue

            # Skip users that ALREADY have an SPN (handled by regular Kerberoast analyzer)
            if target_user.extras.get("hasspn"):
                continue

            for ace in target_user.aces:
                if not isinstance(ace, dict):
                    continue

                right = ace.get("RightName", "")
                if right in SPN_WRITE_RIGHTS:
                    controller_sid = ace.get("PrincipalSID", "")
                    if not controller_sid:
                        continue

                    controller = store.resolve_sid(controller_sid)

                    data.append({
                        "target_user": target_user.name,
                        "target_sid": target_user.sid,
                        "controller": controller.name,
                        "controller_sid": controller_sid,
                        "controller_type": controller.object_type,
                        "right": right,
                    })

        if not data:
            return None

        return Finding(
            title="Targeted Kerberoastable Users",
            severity=Severity.HIGH,
            summary=f"Found {len(data)} user object(s) with dangerous write permissions allowing Targeted Kerberoasting",
            data=data,
            recommendation="Restrict GenericAll, WriteProperty, and WriteDacl permissions on user objects.",
            eli5=(
                "Targeted Kerberoasting occurs when an account doesn't have a Service Principal Name (SPN), "
                "but an attacker has permission to write one to it. Once written, the attacker requests a Kerberos "
                "ticket for the account and cracks its password offline."
            ),
            remediation=(
                "1. Audit ACEs on user accounts and remove GenericAll/WriteProperty permissions for non-admin principals.\n"
                "2. Monitor for Event ID 5136 (Directory Service Changes) targeting the servicePrincipalName attribute."
            ),
            playbooks=[
                "Set-DomainObject -Identity '<TARGET_USER>' -Set @{serviceprincipalname='HTTP/fake'}",
                "Get-DomainUser -Identity '<TARGET_USER>' | Get-KerberoastHash",
            ],
        )
