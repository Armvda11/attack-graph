"""
rule_engine.py — Moteur de règles forward-chaining pour la génération de graphes d'attaque

Principe :
    Le moteur lit la Knowledge Base (graphe RDF) et dérive de nouveaux faits
    (états attaquants et étapes d'attaque) via un ensemble de règles.

    Chaque règle a la forme :
        IF <préconditions sur le KG>
        THEN <ajouter des triplets atk: au graphe>

Règles implémentées :
    R1 — Initial access via exploit d'application publique (réseau → DMZ, vuln RCE, priv=none)
    R2 — Initial access via exploit de service réseau (inter-zone, vuln RCE/priv=none)
    R3 — Escalade de privilèges locale (user → local_admin via vuln privesc)
    R4 — Pass-the-hash / mouvement latéral (cred NTLM + zone accessible)
    R5 — Exploitation de services distants (SMB/RDP, user ou local_admin)
    R6 — Accès au DC via Zerologon (réseau → DC, vuln auth_bypass, priv=network_access)
    R7 — noPac / sAMAccountName spoofing (user → domain_admin via DC)
    R8 — Dump de credentials depuis hôte compromis (local_admin → credentials)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from rdflib import Graph, Literal, Namespace, RDF, URIRef, XSD
from rdflib.namespace import RDFS

NET = Namespace("http://attack-graph.io/ontology/network#")
ATK = Namespace("http://attack-graph.io/ontology/attack#")
DATA = Namespace("http://attack-graph.io/data/")

PRIVILEGE_ORDER = ["none", "credential", "user", "local_admin", "domain_admin"]

# Import tardif pour éviter la dépendance circulaire à l'import
def _exploit_prob(cvss_vector: str) -> float:
    """Proxy vers scorer.cvss_vector_to_exploit_prob."""
    from src.scorer import cvss_vector_to_exploit_prob
    return cvss_vector_to_exploit_prob(cvss_vector)


@dataclass
class AttackState:
    """État de l'attaquant : sur quel hôte, avec quel niveau de privilège."""
    host_id: str
    privilege: str   # none | credential | user | local_admin | domain_admin
    host_uri: URIRef
    state_id: str = ""

    def __post_init__(self) -> None:
        self.state_id = f"state_{self.host_id}_{self.privilege}"

    def privilege_level(self) -> int:
        return PRIVILEGE_ORDER.index(self.privilege) if self.privilege in PRIVILEGE_ORDER else -1

    def __hash__(self) -> int:
        return hash(self.state_id)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AttackState) and self.state_id == other.state_id


@dataclass
class AttackStep:
    """Étape : transition d'un état à un autre, via une technique et une CVE."""
    step_id: str
    from_state: AttackState
    to_state: AttackState
    vuln_id: str
    vuln_uri: URIRef
    technique_ids: list[str]
    cvss: float
    description: str
    exploit_prob: float = 0.0      # P(exploitation) calculée depuis le vecteur CVSS 3.x
    source_host_id: Optional[str] = None


class RuleEngine:
    """Moteur de règles forward-chaining sur le graphe RDF."""

    def __init__(self, g: Graph) -> None:
        self.g = g
        self._step_counter = 0

        # Pré-calcul des structures nécessaires
        self._hosts = self._index_hosts()
        self._vulns = self._index_vulnerabilities()
        self._zones = self._index_zones()
        self._reachable = self._build_reachability()

    # ── Indexation ──────────────────────────────────────────────────────────

    def _index_hosts(self) -> dict[str, dict]:
        hosts = {}
        for h in self.g.subjects(RDF.type, NET.Host):
            hid = str(self.g.value(h, NET.hostLabel) or "")
            zone_uri = self.g.value(h, NET.inZone)
            zone_id = str(self.g.value(zone_uri, RDFS.label) or "").lower().replace(" ", "_") if zone_uri else ""
            # Use zone URI as key
            zone_key = str(zone_uri).split("/")[-1] if zone_uri else ""
            cves = [str(self.g.value(v, RDFS.label)) for v in self.g.objects(h, NET.hasVulnerability)]
            crown = bool(self.g.value(h, NET.isCrownJewel))
            hosts[hid] = {
                "uri": h,
                "zone_uri": zone_uri,
                "zone_key": zone_key,
                "cves": cves,
                "is_crown_jewel": crown,
                "os": str(self.g.value(h, NET.operatingSystem) or ""),
            }
        return hosts

    def _index_vulnerabilities(self) -> dict[str, dict]:
        vulns = {}
        for v in self.g.subjects(RDF.type, NET.Vulnerability):
            vid = str(self.g.value(v, RDFS.label) or "")
            types = [str(t) for t in self.g.objects(v, NET.vulnType)]
            techs = [
                str(self.g.value(t, ATK.techniqueId) or str(t).split("/")[-1])
                for t in self.g.objects(v, ATK.usesATTACKTechnique)
            ]
            cvss_vector = str(self.g.value(v, NET.cvssVector) or "")
            vulns[vid] = {
                "uri": v,
                "types": types,
                "cvss": float(self.g.value(v, NET.cvssScore) or 0),
                "cvss_vector": cvss_vector,
                "exploit_prob": _exploit_prob(cvss_vector),
                "priv_required": str(self.g.value(v, NET.privilegeRequired) or "none"),
                "priv_gained": str(self.g.value(v, NET.privilegeGained) or "user"),
                "techniques": techs,
                "description": str(self.g.value(v, NET.vulnDescription) or ""),
            }
        return vulns

    def _index_zones(self) -> dict[str, URIRef]:
        zones = {}
        for z in self.g.subjects(RDF.type, NET.NetworkZone):
            zid = str(z).split("/")[-1]
            zones[zid] = z
        return zones

    def _build_reachability(self) -> set[tuple[str, str]]:
        """Retourne toutes les paires (zone_src, zone_dst) accessibles."""
        reachable = set()
        for src in self.g.subjects(RDF.type, NET.NetworkZone):
            src_key = str(src).split("/")[-1]
            for dst in self.g.objects(src, NET.reachableFrom):
                dst_key = str(dst).split("/")[-1]
                reachable.add((src_key, dst_key))
        # Internet toujours accessible depuis lui-même (point de départ)
        reachable.add(("internet", "internet"))
        return reachable

    def _zone_reachable(self, from_zone: str, to_zone: str) -> bool:
        return (from_zone, to_zone) in self._reachable

    def _next_id(self) -> str:
        self._step_counter += 1
        return f"step_{self._step_counter:04d}"

    # ── Moteur principal ─────────────────────────────────────────────────────

    def run(self) -> tuple[list[AttackState], list[AttackStep]]:
        """
        Applique les règles en forward-chaining jusqu'à point fixe.
        Retourne la liste de tous les états et étapes dérivés.
        """
        # État initial : attaquant sur Internet, aucun accès
        internet_host_id = "__internet__"
        internet_uri = DATA["internet_origin"]
        initial_state = AttackState(
            host_id=internet_host_id,
            privilege="none",
            host_uri=internet_uri,
        )
        initial_state.state_id = "state_internet_none"

        states: set[AttackState] = {initial_state}
        steps: list[AttackStep] = []
        frontier: set[AttackState] = {initial_state}
        visited_pairs: set[tuple[str, str]] = set()  # (from_state_id, to_state_id)

        max_iterations = 20
        iteration = 0

        while frontier and iteration < max_iterations:
            iteration += 1
            new_states: set[AttackState] = set()
            new_steps: list[AttackStep] = []

            for current_state in list(frontier):
                derived = self._apply_all_rules(current_state, visited_pairs)
                for step in derived:
                    pair = (step.from_state.state_id, step.to_state.state_id)
                    if pair not in visited_pairs:
                        visited_pairs.add(pair)
                        new_steps.append(step)
                        if step.to_state not in states:
                            new_states.add(step.to_state)

            steps.extend(new_steps)
            states.update(new_states)
            frontier = new_states

        print(f"[rule_engine] {len(states)} états, {len(steps)} étapes dérivés en {iteration} itérations.")
        return list(states), steps

    def _apply_all_rules(self, state: AttackState, visited: set) -> list[AttackStep]:
        derived = []
        derived.extend(self._rule_r1_r2_initial_access(state))
        derived.extend(self._rule_r3_privesc(state))
        derived.extend(self._rule_r5_lateral_exploitation(state))
        derived.extend(self._rule_r6_zerologon(state))
        derived.extend(self._rule_r7_nopac(state))
        return derived

    # ── Règles ───────────────────────────────────────────────────────────────

    def _rule_r1_r2_initial_access(self, state: AttackState) -> list[AttackStep]:
        """
        R1/R2 — Exploit d'un service réseau accessible depuis la zone actuelle.
        Précondition : vuln de type RCE, priv_required=none, zone cible accessible.
        """
        steps = []
        current_zone = (
            "__internet__"
            if state.host_id == "__internet__"
            else self._hosts.get(state.host_id, {}).get("zone_key", "")
        )
        # L'attaquant peut atteindre une cible si elle est dans une zone accessible
        for host_id, host_info in self._hosts.items():
            target_zone = host_info["zone_key"]

            # Depuis internet, on peut seulement atteindre dmz
            if state.host_id == "__internet__":
                if not self._zone_reachable("internet", target_zone):
                    continue
            else:
                if not self._zone_reachable(current_zone, target_zone):
                    continue

            for cve_id in host_info["cves"]:
                vuln = self._vulns.get(cve_id)
                if not vuln:
                    continue
                if "RCE" not in vuln["types"]:
                    continue
                if vuln["priv_required"] != "none":
                    continue

                to_priv = vuln["priv_gained"]
                to_state = AttackState(
                    host_id=host_id,
                    privilege=to_priv,
                    host_uri=host_info["uri"],
                )
                step = AttackStep(
                    step_id=self._next_id(),
                    from_state=state,
                    to_state=to_state,
                    vuln_id=cve_id,
                    vuln_uri=vuln["uri"],
                    technique_ids=vuln["techniques"],
                    cvss=vuln["cvss"],
                    exploit_prob=vuln["exploit_prob"],
                    description=(
                        f"Exploitation de {cve_id} ({vuln['description'][:60]}…) "
                        f"sur {host_id} → accès '{to_priv}'"
                    ),
                    source_host_id=state.host_id,
                )
                steps.append(step)
        return steps

    def _rule_r3_privesc(self, state: AttackState) -> list[AttackStep]:
        """
        R3 — Escalade de privilèges locale sur l'hôte courant.
        Précondition : accès 'user' sur un hôte + vuln de type privesc sur ce hôte.
        """
        if state.host_id == "__internet__":
            return []
        if state.privilege not in ("user", "credential"):
            return []

        host_info = self._hosts.get(state.host_id, {})
        steps = []

        for cve_id in host_info.get("cves", []):
            vuln = self._vulns.get(cve_id)
            if not vuln:
                continue
            if "privesc" not in vuln["types"]:
                continue
            if vuln["priv_required"] not in ("user", "none"):
                continue

            to_priv = vuln["priv_gained"]
            if PRIVILEGE_ORDER.index(to_priv) <= PRIVILEGE_ORDER.index(state.privilege):
                continue  # Pas d'escalade

            to_state = AttackState(
                host_id=state.host_id,
                privilege=to_priv,
                host_uri=host_info["uri"],
            )
            step = AttackStep(
                step_id=self._next_id(),
                from_state=state,
                to_state=to_state,
                vuln_id=cve_id,
                vuln_uri=vuln["uri"],
                technique_ids=vuln["techniques"],
                cvss=vuln["cvss"],
                exploit_prob=vuln["exploit_prob"],
                description=(
                    f"Escalade de privilèges via {cve_id} sur {state.host_id} : "
                    f"'{state.privilege}' → '{to_priv}'"
                ),
                source_host_id=state.host_id,
            )
            steps.append(step)
        return steps

    def _rule_r5_lateral_exploitation(self, state: AttackState) -> list[AttackStep]:
        """
        R5 — Mouvement latéral : exploitation de services distants (SMB, RDP).
        Précondition : accès local_admin ou user + zone cible accessible.
        Utilise des vulnérabilités sur l'hôte cible nécessitant priv=user/local_admin.
        """
        if state.host_id == "__internet__":
            return []
        if state.privilege not in ("user", "local_admin"):
            return []

        host_info = self._hosts.get(state.host_id, {})
        current_zone = host_info.get("zone_key", "")
        steps = []

        for target_id, target_info in self._hosts.items():
            if target_id == state.host_id:
                continue
            target_zone = target_info["zone_key"]
            if not self._zone_reachable(current_zone, target_zone):
                continue

            for cve_id in target_info.get("cves", []):
                vuln = self._vulns.get(cve_id)
                if not vuln:
                    continue
                if "RCE" not in vuln["types"] and "privesc" not in vuln["types"]:
                    continue
                # La vuln doit nécessiter un accès qu'on a déjà
                if vuln["priv_required"] not in ("none", "user", state.privilege):
                    continue

                to_priv = vuln["priv_gained"]
                if to_priv == "domain_admin":
                    continue  # Réservé aux règles R6/R7

                to_state = AttackState(
                    host_id=target_id,
                    privilege=to_priv,
                    host_uri=target_info["uri"],
                )
                step = AttackStep(
                    step_id=self._next_id(),
                    from_state=state,
                    to_state=to_state,
                    vuln_id=cve_id,
                    vuln_uri=vuln["uri"],
                    technique_ids=vuln["techniques"],
                    cvss=vuln["cvss"],
                    exploit_prob=vuln["exploit_prob"],
                    description=(
                        f"Mouvement latéral depuis {state.host_id} → {target_id} "
                        f"via {cve_id} ('{state.privilege}' → '{to_priv}')"
                    ),
                    source_host_id=state.host_id,
                )
                steps.append(step)
        return steps

    def _rule_r6_zerologon(self, state: AttackState) -> list[AttackStep]:
        """
        R6 — Zerologon : accès direct Domain Admin depuis réseau local.
        Précondition : accès user ou local_admin dans lan_servers ou lan_users,
                       hôte dc01 accessible, CVE-2020-1472 présente.
        """
        if state.host_id == "__internet__":
            return []
        if state.privilege not in ("user", "local_admin"):
            return []

        host_info = self._hosts.get(state.host_id, {})
        current_zone = host_info.get("zone_key", "")
        steps = []

        for target_id, target_info in self._hosts.items():
            if not target_info.get("is_crown_jewel"):
                continue
            target_zone = target_info["zone_key"]
            if not self._zone_reachable(current_zone, target_zone):
                continue

            for cve_id in target_info.get("cves", []):
                if cve_id != "CVE-2020-1472":
                    continue
                vuln = self._vulns.get(cve_id)
                if not vuln:
                    continue

                to_state = AttackState(
                    host_id=target_id,
                    privilege="domain_admin",
                    host_uri=target_info["uri"],
                )
                step = AttackStep(
                    step_id=self._next_id(),
                    from_state=state,
                    to_state=to_state,
                    vuln_id=cve_id,
                    vuln_uri=vuln["uri"],
                    technique_ids=vuln["techniques"],
                    cvss=vuln["cvss"],
                    exploit_prob=vuln["exploit_prob"],
                    description=(
                        f"Zerologon depuis {state.host_id} → {target_id} : "
                        f"accès domain_admin sans credentials via {cve_id}"
                    ),
                    source_host_id=state.host_id,
                )
                steps.append(step)
        return steps

    def _rule_r7_nopac(self, state: AttackState) -> list[AttackStep]:
        """
        R7 — noPac/sAMAccountName spoofing : domain_admin depuis un compte domaine.
        Précondition : accès user sur lan_users ou lan_servers, DC accessible.
        """
        if state.host_id == "__internet__":
            return []
        if state.privilege != "user":
            return []

        host_info = self._hosts.get(state.host_id, {})
        current_zone = host_info.get("zone_key", "")
        steps = []

        for target_id, target_info in self._hosts.items():
            if not target_info.get("is_crown_jewel"):
                continue
            target_zone = target_info["zone_key"]
            if not self._zone_reachable(current_zone, target_zone):
                continue

            for cve_id in target_info.get("cves", []):
                if cve_id != "CVE-2021-42278":
                    continue
                vuln = self._vulns.get(cve_id)
                if not vuln:
                    continue

                to_state = AttackState(
                    host_id=target_id,
                    privilege="domain_admin",
                    host_uri=target_info["uri"],
                )
                step = AttackStep(
                    step_id=self._next_id(),
                    from_state=state,
                    to_state=to_state,
                    vuln_id=cve_id,
                    vuln_uri=vuln["uri"],
                    technique_ids=vuln["techniques"],
                    cvss=vuln["cvss"],
                    exploit_prob=vuln["exploit_prob"],
                    description=(
                        f"noPac depuis {state.host_id} → {target_id} : "
                        f"compte utilisateur → domain_admin via {cve_id}"
                    ),
                    source_host_id=state.host_id,
                )
                steps.append(step)
        return steps

    # ── Sérialisation RDF ────────────────────────────────────────────────────

    def write_to_graph(self, states: list[AttackState], steps: list[AttackStep]) -> None:
        """
        Ajoute tous les états et étapes dérivés dans le graphe RDF.

        Nouvelles propriétés écrites :
          - atk:exploitProbability : P(exploitation) calculée depuis le vecteur CVSS 3.x
          - atk:attackLeadsTo     : relation transitive entre états (OWL-RL matérialisera
                                    la fermeture transitive après l'appel à apply_owl_reasoning)
        """
        g = self.g
        seen_states: set[str] = set()

        for state in states:
            if state.state_id in seen_states:
                continue
            seen_states.add(state.state_id)
            uri = DATA[state.state_id]
            g.add((uri, RDF.type, ATK.AttackState))
            g.add((uri, ATK.stateId, Literal(state.state_id)))
            g.add((uri, ATK.statePrivilege, Literal(state.privilege)))
            g.add((uri, RDFS.label, Literal(f"[{state.privilege}] {state.host_id}")))
            if state.host_uri != DATA["internet_origin"]:
                g.add((uri, ATK.onHost, state.host_uri))

        for step in steps:
            uri = DATA[step.step_id]
            g.add((uri, RDF.type, ATK.AttackStep))
            g.add((uri, ATK.stepId, Literal(step.step_id)))
            g.add((uri, ATK.fromState, DATA[step.from_state.state_id]))
            g.add((uri, ATK.toState, DATA[step.to_state.state_id]))
            g.add((uri, ATK.exploitsVuln, step.vuln_uri))
            g.add((uri, ATK.targetsHost, step.to_state.host_uri))
            g.add((uri, ATK.cvssScore, Literal(step.cvss, datatype=XSD.decimal)))
            g.add((uri, ATK.exploitProbability, Literal(step.exploit_prob, datatype=XSD.decimal)))
            g.add((uri, ATK.stepDescription, Literal(step.description)))
            g.add((uri, RDFS.label, Literal(step.description[:80])))

            # Relation directe source → cible pour la fermeture transitive OWL-RL
            g.add((
                DATA[step.from_state.state_id],
                ATK.attackLeadsTo,
                DATA[step.to_state.state_id],
            ))

            if step.source_host_id and step.source_host_id != "__internet__":
                src_host = self._hosts.get(step.source_host_id, {})
                if src_host.get("uri"):
                    g.add((uri, ATK.sourceHost, src_host["uri"]))

            for tid in step.technique_ids:
                tech_uri = DATA[tid.replace(".", "_")]
                g.add((uri, ATK.usesATTACKTechnique, tech_uri))

        print(f"[rule_engine] {len(steps)} étapes écrites dans le graphe RDF.")
