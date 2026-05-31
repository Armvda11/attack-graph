"""
loader.py — Chargement des données YAML/JSON dans un graphe RDF (rdflib)

Charge :
  - data/network_topology.yaml → triples réseau (net:)
  - data/vulnerabilities.json  → triples CVE (net:Vulnerability)
  - data/attck_subset.yaml     → triples techniques ATT&CK (atk:)
  - ontology/network.ttl       → ontologie réseau
  - ontology/attack.ttl        → ontologie d'attaque
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from rdflib import Graph, Literal, Namespace, RDF, URIRef, XSD
from rdflib.namespace import RDFS, OWL

# ── Namespaces ────────────────────────────────────────────────────────────────
NET = Namespace("http://attack-graph.io/ontology/network#")
ATK = Namespace("http://attack-graph.io/ontology/attack#")
DATA = Namespace("http://attack-graph.io/data/")

ROOT = Path(__file__).parent.parent


def _safe_uri(value: str) -> str:
    """Convertit une chaîne en fragment URI valide."""
    return value.replace(" ", "_").replace("/", "-").replace(".", "_").replace(":", "_")


def build_knowledge_graph(topology_path: Path | None = None, vuln_path: Path | None = None) -> Graph:
    """Construit et retourne le graphe RDF complet.

    Args:
        topology_path: Chemin vers un fichier YAML de topologie réseau.
                       Si None, utilise data/network_topology.yaml par défaut.
        vuln_path: Chemin vers un fichier JSON de vulnérabilités.
                   Si None, utilise data/vulnerabilities.json par défaut.
    """
    g = Graph()
    g.bind("net", NET)
    g.bind("atk", ATK)
    g.bind("data", DATA)
    g.bind("rdfs", RDFS)
    g.bind("owl", OWL)

    # Charge les ontologies
    g.parse(ROOT / "ontology" / "network.ttl", format="turtle")
    g.parse(ROOT / "ontology" / "attack.ttl", format="turtle")

    # Charge les données
    _load_vulnerabilities(g, vuln_path)
    _load_attck_techniques(g)
    _load_network_topology(g, topology_path)

    return g


# ── Loaders ────────────────────────────────────────────────────────────────────

def _load_vulnerabilities(g: Graph, vuln_path: Path | None = None) -> None:
    """Charge les CVEs depuis vulnerabilities.json et ajoute les assertions de sous-classes OWL."""
    path = vuln_path or (ROOT / "data" / "vulnerabilities.json")
    data = json.loads(path.read_text())

    for vuln in data["vulnerabilities"]:
        cve_id = vuln["id"]
        uri = DATA[_safe_uri(cve_id)]

        g.add((uri, RDF.type, NET.Vulnerability))
        g.add((uri, RDFS.label, Literal(cve_id)))
        g.add((uri, NET.vulnDescription, Literal(vuln["description"])))
        g.add((uri, NET.cvssScore, Literal(vuln["cvss"], datatype=XSD.decimal)))
        g.add((uri, NET.cvssVector, Literal(vuln["cvss_vector"])))
        g.add((uri, NET.privilegeRequired, Literal(vuln["privilege_required"])))
        g.add((uri, NET.privilegeGained, Literal(vuln["privilege_gained"])))

        for vtype in vuln.get("type", []):
            g.add((uri, NET.vulnType, Literal(vtype)))

        # ── Assertions de sous-classes OWL ────────────────────────────────────
        # Ces assertions permettent au raisonneur OWL-RL de dériver
        # que chaque instance est aussi de type net:Vulnerability (via rdfs:subClassOf).
        types_set = set(vuln.get("type", []))
        if "RCE" in types_set:
            g.add((uri, RDF.type, NET.RCEVulnerability))
        if "privesc" in types_set:
            g.add((uri, RDF.type, NET.PrivEscVulnerability))
        if "auth_bypass" in types_set:
            g.add((uri, RDF.type, NET.AuthBypassVulnerability))
        if vuln["cvss"] >= 9.0:
            g.add((uri, RDF.type, NET.CriticalVulnerability))

        for tid in vuln.get("mitre_techniques", []):
            tech_uri = DATA[_safe_uri(tid)]
            g.add((uri, ATK.usesATTACKTechnique, tech_uri))


def _load_attck_techniques(g: Graph) -> None:
    """Charge les techniques ATT&CK depuis attck_subset.yaml."""
    path = ROOT / "data" / "attck_subset.yaml"
    data = yaml.safe_load(path.read_text())

    for tech in data["techniques"]:
        uri = DATA[_safe_uri(tech["id"])]
        g.add((uri, RDF.type, ATK.ATTACKTechnique))
        g.add((uri, ATK.techniqueId, Literal(tech["id"])))
        g.add((uri, ATK.techniqueName, Literal(tech["name"])))
        g.add((uri, ATK.techniqueTactic, Literal(tech["tactic"])))
        g.add((uri, RDFS.label, Literal(f"{tech['id']} — {tech['name']}")))
        g.add((uri, RDFS.comment, Literal(tech["description"])))


def _load_network_topology(g: Graph, topology_path: Path | None = None) -> None:
    """Charge la topologie réseau depuis un fichier YAML."""
    path = topology_path or (ROOT / "data" / "network_topology.yaml")
    data = yaml.safe_load(path.read_text())

    # Zones réseau
    zone_uris: dict[str, URIRef] = {}
    for zone in data["zones"]:
        uri = DATA[_safe_uri(zone["id"])]
        zone_uris[zone["id"]] = uri
        g.add((uri, RDF.type, NET.NetworkZone))
        g.add((uri, RDFS.label, Literal(zone["label"])))

    # Règles de pare-feu → relation reachableFrom entre zones
    for rule in data["firewall_rules"]:
        src_uri = zone_uris[rule["src"]]
        dst_uri = zone_uris[rule["dst"]]
        # Zone src peut atteindre zone dst
        g.add((src_uri, NET.reachableFrom, dst_uri))

        # Nœud règle optionnel pour garder les ports
        rule_uri = DATA[f"fw_{_safe_uri(rule['src'])}_{_safe_uri(rule['dst'])}"]
        g.add((rule_uri, RDF.type, NET.FirewallRule))
        g.add((rule_uri, NET.ruleFrom, src_uri))
        g.add((rule_uri, NET.ruleTo, dst_uri))
        g.add((rule_uri, NET.rulePorts, Literal(str(rule["ports"]))))
        g.add((rule_uri, RDFS.label, Literal(rule.get("label", ""))))

    # Hôtes
    host_uris: dict[str, URIRef] = {}
    for host in data["hosts"]:
        uri = DATA[_safe_uri(host["id"])]
        host_uris[host["id"]] = uri

        g.add((uri, RDF.type, NET.Host))
        g.add((uri, RDFS.label, Literal(host["label"])))
        g.add((uri, NET.ipAddress, Literal(host["ip"])))
        g.add((uri, NET.operatingSystem, Literal(host["os"])))
        g.add((uri, NET.hostLabel, Literal(host["id"])))
        g.add((uri, NET.isCrownJewel, Literal(host["crown_jewel"], datatype=XSD.boolean)))

        # Zone
        zone_uri = zone_uris[host["zone"]]
        g.add((uri, NET.inZone, zone_uri))

        # Services
        for svc in host.get("services", []):
            svc_uri = DATA[f"{_safe_uri(host['id'])}_{_safe_uri(svc['name'])}_{svc['port']}"]
            g.add((svc_uri, RDF.type, NET.Service))
            g.add((svc_uri, NET.serviceName, Literal(svc["name"])))
            g.add((svc_uri, NET.servicePort, Literal(svc["port"], datatype=XSD.integer)))
            g.add((svc_uri, NET.serviceProtocol, Literal(svc["protocol"])))
            g.add((svc_uri, NET.serviceVersion, Literal(svc["version"])))
            g.add((svc_uri, RDFS.label, Literal(f"{svc['name']}:{svc['port']} ({svc['version']})")))
            g.add((uri, NET.hasService, svc_uri))

        # CVEs
        for cve_id in host.get("cves", []):
            cve_uri = DATA[_safe_uri(cve_id)]
            g.add((uri, NET.hasVulnerability, cve_uri))

    # Credentials
    for cred in data.get("credentials", []):
        cred_uri = DATA[_safe_uri(cred["id"])]
        g.add((cred_uri, RDF.type, NET.Credential))
        g.add((cred_uri, RDFS.label, Literal(cred["label"])))
        g.add((cred_uri, NET.credType, Literal(cred["type"])))
        g.add((cred_uri, NET.credPrivilege, Literal(cred["privilege"])))


def save_graph(g: Graph, path: Path) -> None:
    """Sérialise le graphe RDF en Turtle."""
    path.parent.mkdir(parents=True, exist_ok=True)
    g.serialize(destination=str(path), format="turtle")
    print(f"[loader] Graphe RDF sauvegardé → {path} ({len(g)} triples)")


def apply_owl_reasoning(g: Graph) -> int:
    """
    Applique le raisonnement OWL-RL sur le graphe (via owlrl).

    Règles activées :
      - owl:TransitiveProperty : clôture transitive de net:reachableFrom et atk:attackLeadsTo
      - rdfs:subClassOf        : héritage de types (RCEVulnerability ⊂ Vulnerability)
      - owl:inverseOf          : inférence des propriétés inverses

    Retourne le nombre de nouveaux triples inférés.
    """
    import owlrl  # import tardif pour ne pas bloquer si absent

    before = len(g)
    owlrl.DeductiveClosure(owlrl.OWLRL_Semantics).expand(g)
    inferred = len(g) - before
    print(f"[owl-rl] Raisonnement terminé : +{inferred} triples inférés ({len(g)} au total)")
    return inferred
