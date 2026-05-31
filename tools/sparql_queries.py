"""
sparql_queries.py — Templates de requêtes SPARQL sur le graphe RDF d'attaque.

Chaque fonction retourne un résultat structuré (liste de dicts ou str).
Le graphe est un objet rdflib.Graph chargé avec les données + étapes dérivées.
"""

from __future__ import annotations

from rdflib import Graph

PREFIXES = """
PREFIX rdf:  <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX net:  <http://attack-graph.io/ontology/network#>
PREFIX atk:  <http://attack-graph.io/ontology/attack#>
PREFIX data: <http://attack-graph.io/data/>
PREFIX xsd:  <http://www.w3.org/2001/XMLSchema#>
"""


def q1_all_attack_steps(g: Graph) -> list[dict]:
    """
    Q1 — Toutes les étapes d'attaque avec leur CVE, CVSS et hôte cible.
    """
    query = PREFIXES + """
    SELECT ?step ?description ?vuln ?cvss ?target
    WHERE {
        ?step a atk:AttackStep ;
              atk:stepDescription ?description ;
              atk:exploitsVuln    ?vuln ;
              atk:cvssScore       ?cvss ;
              atk:targetsHost     ?target .
    }
    ORDER BY DESC(?cvss)
    """
    results = []
    for row in g.query(query):
        results.append({
            "step": str(row.step).split("/")[-1],
            "description": str(row.description),
            "vuln": str(row.vuln).split("/")[-1],
            "cvss": float(row.cvss),
            "target": str(row.target).split("/")[-1],
        })
    return results


def q2_hosts_with_critical_vulns(g: Graph, min_cvss: float = 8.0) -> list[dict]:
    """
    Q2 — Hôtes ayant au moins une CVE avec CVSS ≥ min_cvss.
    """
    query = PREFIXES + f"""
    SELECT ?host ?hostLabel ?vuln ?cvss ?description
    WHERE {{
        ?host a net:Host ;
              rdfs:label ?hostLabel ;
              net:hasVulnerability ?vuln .
        ?vuln net:cvssScore ?cvss ;
              net:vulnDescription ?description .
        FILTER (?cvss >= {min_cvss})
    }}
    ORDER BY ?hostLabel DESC(?cvss)
    """
    results = []
    for row in g.query(query):
        results.append({
            "host": str(row.host).split("/")[-1],
            "host_label": str(row.hostLabel),
            "vuln": str(row.vuln).split("/")[-1],
            "cvss": float(row.cvss),
            "description": str(row.description)[:80],
        })
    return results


def q3_techniques_used(g: Graph) -> list[dict]:
    """
    Q3 — Techniques ATT&CK utilisées dans le graphe d'attaque (avec fréquence).
    """
    query = PREFIXES + """
    SELECT ?techId ?techName ?tactic (COUNT(?step) AS ?freq)
    WHERE {
        ?step a atk:AttackStep ;
              atk:usesATTACKTechnique ?tech .
        ?tech atk:techniqueId   ?techId ;
              atk:techniqueName  ?techName ;
              atk:techniqueTactic ?tactic .
    }
    GROUP BY ?techId ?techName ?tactic
    ORDER BY DESC(?freq)
    """
    results = []
    for row in g.query(query):
        results.append({
            "technique_id": str(row.techId),
            "technique_name": str(row.techName),
            "tactic": str(row.tactic),
            "frequency": int(row.freq),
        })
    return results


def q4_crown_jewels_reachable(g: Graph) -> list[dict]:
    """
    Q4 — Crown jewels directement atteignables (états domain_admin sur hôtes crown_jewel).
    """
    query = PREFIXES + """
    SELECT DISTINCT ?host ?label ?privilege
    WHERE {
        ?state a atk:AttackState ;
               atk:onHost      ?host ;
               atk:statePrivilege ?privilege .
        ?host net:isCrownJewel true ;
              rdfs:label ?label .
        FILTER (?privilege = "domain_admin")
    }
    """
    results = []
    for row in g.query(query):
        results.append({
            "host": str(row.host).split("/")[-1],
            "label": str(row.label),
            "privilege": str(row.privilege),
        })
    return results


def q5_steps_targeting_host(g: Graph, host_label: str) -> list[dict]:
    """
    Q5 — Toutes les étapes d'attaque ciblant un hôte précis.
    """
    query = PREFIXES + f"""
    SELECT ?step ?description ?vuln ?cvss ?fromPriv
    WHERE {{
        ?step a atk:AttackStep ;
              atk:stepDescription ?description ;
              atk:exploitsVuln    ?vuln ;
              atk:cvssScore       ?cvss ;
              atk:targetsHost     ?host ;
              atk:fromState       ?from .
        ?from atk:statePrivilege ?fromPriv .
        ?host net:hostLabel "{host_label}" .
    }}
    ORDER BY DESC(?cvss)
    """
    results = []
    for row in g.query(query):
        results.append({
            "step": str(row.step).split("/")[-1],
            "description": str(row.description),
            "vuln": str(row.vuln).split("/")[-1],
            "cvss": float(row.cvss),
            "from_privilege": str(row.fromPriv),
        })
    return results


def q6_hosts_by_zone(g: Graph) -> list[dict]:
    """
    Q6 — Inventaire des hôtes par zone réseau.
    """
    query = PREFIXES + """
    SELECT ?zone ?zoneLabel ?host ?hostLabel ?ip ?os
    WHERE {
        ?host a net:Host ;
              net:inZone ?zone ;
              rdfs:label  ?hostLabel ;
              net:ipAddress ?ip ;
              net:operatingSystem ?os .
        ?zone rdfs:label ?zoneLabel .
    }
    ORDER BY ?zoneLabel ?hostLabel
    """
    results = []
    for row in g.query(query):
        results.append({
            "zone": str(row.zone).split("/")[-1],
            "zone_label": str(row.zoneLabel),
            "host": str(row.host).split("/")[-1],
            "host_label": str(row.hostLabel),
            "ip": str(row.ip),
            "os": str(row.os),
        })
    return results


def q7_high_risk_steps(g: Graph, top_n: int = 5) -> list[dict]:
    """
    Q7 — Top N étapes d'attaque les plus risquées (CVSS le plus élevé).
    """
    query = PREFIXES + f"""
    SELECT ?step ?description ?cvss ?target ?targetLabel ?techId
    WHERE {{
        ?step a atk:AttackStep ;
              atk:stepDescription ?description ;
              atk:cvssScore       ?cvss ;
              atk:targetsHost     ?target ;
              atk:usesATTACKTechnique ?tech .
        ?target rdfs:label ?targetLabel .
        ?tech atk:techniqueId ?techId .
    }}
    ORDER BY DESC(?cvss)
    LIMIT {top_n}
    """
    results = []
    for row in g.query(query):
        results.append({
            "step": str(row.step).split("/")[-1],
            "description": str(row.description),
            "cvss": float(row.cvss),
            "target": str(row.target).split("/")[-1],
            "target_label": str(row.targetLabel),
            "technique_id": str(row.techId),
        })
    return results


def run_all_queries(g: Graph) -> dict:
    """Lance toutes les requêtes et retourne les résultats."""
    return {
        "q1_all_steps": q1_all_attack_steps(g),
        "q2_critical_hosts": q2_hosts_with_critical_vulns(g, min_cvss=8.0),
        "q3_techniques": q3_techniques_used(g),
        "q4_crown_jewels": q4_crown_jewels_reachable(g),
        "q6_hosts_by_zone": q6_hosts_by_zone(g),
        "q7_high_risk": q7_high_risk_steps(g, top_n=5),
        "q8_transitive_reachability": q8_transitive_zone_reachability(g),
        "q9_critical_vulns_owl": q9_critical_vulns_by_owl_class(g),
        "q10_reachable_states": q10_attack_state_reachability(g),
    }


def q8_transitive_zone_reachability(g: Graph) -> list[dict]:
    """
    Q8 — Accessibilité transitive entre zones réseau (après raisonnement OWL-RL).

    Exploite la matérialisation de owl:TransitiveProperty sur net:reachableFrom.
    Sans OWL-RL, cette requête ne retournerait que les connexions directes de pare-feu.
    Avec OWL-RL, les connexions transitives (ex: internet → lan_servers via dmz) sont
    présentes comme triples explicites dans le graphe.
    """
    query = PREFIXES + """
    SELECT ?srcLabel ?dstLabel
    WHERE {
        ?src a net:NetworkZone ;
             rdfs:label ?srcLabel ;
             net:reachableFrom ?dst .
        ?dst a net:NetworkZone ;
             rdfs:label ?dstLabel .
    }
    ORDER BY ?srcLabel ?dstLabel
    """
    results = []
    for row in g.query(query):
        results.append({
            "from_zone": str(row.srcLabel),
            "to_zone": str(row.dstLabel),
        })
    return results


def q9_critical_vulns_by_owl_class(g: Graph) -> list[dict]:
    """
    Q9 — Vulnérabilités critiques via la hiérarchie OWL (raisonnement par subsomption).

    Utilise net:CriticalVulnerability rdfs:subClassOf net:Vulnerability.
    Le raisonneur OWL-RL a inféré que toute instance de net:CriticalVulnerability
    est aussi de type net:Vulnerability — et les instances ont été typées dans loader.py.
    Cette requête est sémantiquement différente d'un FILTER(cvss >= 9.0) :
    elle raisonne sur la taxonomie de classes, pas sur les valeurs numériques.
    """
    query = PREFIXES + """
    SELECT ?host ?hostLabel ?vuln ?vulnLabel ?cvss ?vulnClass
    WHERE {
        ?host a net:Host ;
              rdfs:label ?hostLabel ;
              net:hasVulnerability ?vuln .
        ?vuln rdfs:label ?vulnLabel ;
              net:cvssScore ?cvss .
        # Classe OWL inférée par le raisonneur
        VALUES ?vulnClass { net:CriticalVulnerability net:RCEVulnerability net:AuthBypassVulnerability }
        ?vuln a ?vulnClass .
    }
    ORDER BY ?hostLabel DESC(?cvss)
    """
    results = []
    for row in g.query(query):
        results.append({
            "host_label": str(row.hostLabel),
            "vuln_label": str(row.vulnLabel),
            "cvss": float(row.cvss),
            "owl_class": str(row.vulnClass).split("#")[-1],
        })
    return results


def q10_attack_state_reachability(g: Graph) -> list[dict]:
    """
    Q10 — États d'attaque transitvement atteignables depuis Internet (OWL-RL + SPARQL).

    atk:attackLeadsTo est déclaré owl:TransitiveProperty dans attack.ttl.
    OWL-RL a matérialisé la fermeture transitive : si A→B et B→C, alors A→C est
    un triple explicite. Cette requête exploite cette matérialisation pour lister
    tous les états accessibles depuis l'état initial, sans opérateur SPARQL '+'.

    Sémantiquement : "depuis Internet, l'attaquant peut éventuellement atteindre ?"
    """
    query = PREFIXES + """
    SELECT DISTINCT ?state ?priv ?hostLabel
    WHERE {
        data:state_internet_none atk:attackLeadsTo ?state .
        ?state atk:statePrivilege ?priv .
        OPTIONAL {
            ?state atk:onHost ?host .
            ?host rdfs:label ?hostLabel .
        }
    }
    ORDER BY ?priv ?hostLabel
    """
    results = []
    for row in g.query(query):
        results.append({
            "state": str(row.state).split("/")[-1],
            "privilege": str(row.priv),
            "host_label": str(row.hostLabel) if row.hostLabel else "—",
        })
    return results

