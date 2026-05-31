"""
graph_builder.py — Construction d'un graphe NetworkX à partir des étapes d'attaque,
                   puis export JSON pour la visualisation D3.js.

Le graphe NetworkX est un DiGraph où :
  - les nœuds sont des AttackState (host + privilege)
  - les arêtes sont des AttackStep (vuln, technique, cvss)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import networkx as nx

if TYPE_CHECKING:
    from src.rule_engine import AttackState, AttackStep

# Couleurs par niveau de privilège (pour D3)
PRIV_COLORS = {
    "none": "#95a5a6",
    "credential": "#f39c12",
    "user": "#3498db",
    "local_admin": "#e67e22",
    "domain_admin": "#e74c3c",
}

# Couleurs par zone réseau
ZONE_COLORS = {
    "internet": "#e74c3c",
    "dmz": "#e67e22",
    "lan_users": "#3498db",
    "lan_servers": "#9b59b6",
    "domain_ctrl": "#1abc9c",
    "__internet__": "#e74c3c",
}


def build_networkx_graph(
    states: list[AttackState],
    steps: list[AttackStep],
    host_meta: dict[str, dict],
) -> nx.DiGraph:
    """
    Construit un graphe NetworkX DiGraph à partir des états et étapes.
    host_meta : {host_id: {zone_key, is_crown_jewel, ...}}
    """
    G = nx.DiGraph()

    # Nœuds
    for state in states:
        zone = host_meta.get(state.host_id, {}).get("zone_key", "__internet__")
        G.add_node(
            state.state_id,
            label=f"{state.host_id}\n[{state.privilege}]",
            host_id=state.host_id,
            privilege=state.privilege,
            zone=zone,
            is_crown_jewel=host_meta.get(state.host_id, {}).get("is_crown_jewel", False),
            color=PRIV_COLORS.get(state.privilege, "#bdc3c7"),
        )

    # Arêtes
    for step in steps:
        G.add_edge(
            step.from_state.state_id,
            step.to_state.state_id,
            step_id=step.step_id,
            vuln_id=step.vuln_id,
            technique_ids=step.technique_ids,
            cvss=step.cvss,
            exploit_prob=step.exploit_prob,
            description=step.description,
        )

    return G


def find_attack_paths(
    G: nx.DiGraph,
    source_id: str = "state_internet_none",
    target_privilege: str = "domain_admin",
) -> list[list[str]]:
    """
    Trouve tous les chemins simples depuis la source vers les nœuds
    de privilege == target_privilege (crown jewels).
    """
    targets = [
        n for n, d in G.nodes(data=True)
        if d.get("privilege") == target_privilege
        and d.get("is_crown_jewel", False)
    ]

    if source_id not in G:
        return []

    all_paths = []
    for target in targets:
        try:
            for path in nx.all_simple_paths(G, source=source_id, target=target, cutoff=8):
                all_paths.append(path)
        except nx.NetworkXNoPath:
            pass

    # Trier par longueur croissante
    all_paths.sort(key=len)
    return all_paths


def compute_criticality(G: nx.DiGraph, paths: list[list[str]]) -> dict[str, float]:
    """
    Calcule la criticité de chaque nœud hôte : proportion de chemins qui passent par lui.
    Retourne {host_id: criticality_score}.
    """
    host_path_count: dict[str, int] = {}
    total_paths = len(paths)

    if total_paths == 0:
        return {}

    for path in paths:
        seen_hosts = set()
        for node_id in path:
            node_data = G.nodes.get(node_id, {})
            host = node_data.get("host_id", "")
            if host and host not in seen_hosts and host != "__internet__":
                seen_hosts.add(host)
                host_path_count[host] = host_path_count.get(host, 0) + 1

    return {
        host: count / total_paths
        for host, count in host_path_count.items()
    }


def export_json(
    G: nx.DiGraph,
    paths: list[list[str]],
    path_scores: list[dict],
    criticality: dict[str, float],
    output_path: Path,
    counterfactuals: list[dict] | None = None,
) -> None:
    """Exporte le graphe en JSON pour la visualisation D3.js."""
    nodes = []
    for node_id, data in G.nodes(data=True):
        crit = criticality.get(data.get("host_id", ""), 0.0)
        nodes.append({
            "id": node_id,
            "label": data.get("label", node_id),
            "host_id": data.get("host_id", ""),
            "privilege": data.get("privilege", ""),
            "zone": data.get("zone", ""),
            "is_crown_jewel": data.get("is_crown_jewel", False),
            "color": data.get("color", "#bdc3c7"),
            "zone_color": ZONE_COLORS.get(data.get("zone", ""), "#bdc3c7"),
            "criticality": round(crit, 3),
        })

    edges = []
    for src, dst, data in G.edges(data=True):
        edges.append({
            "source": src,
            "target": dst,
            "step_id": data.get("step_id", ""),
            "vuln_id": data.get("vuln_id", ""),
            "technique_ids": data.get("technique_ids", []),
            "cvss": data.get("cvss", 0.0),
            "exploit_prob": data.get("exploit_prob", 0.0),
            "description": data.get("description", ""),
        })

    # Serialize attack paths (top 10 max)
    serialized_paths = []
    for scored_path in path_scores[:10]:
        serialized_paths.append({
            "path": scored_path["path"],
            "length": scored_path["length"],
            "risk_score": round(scored_path["risk_score"], 4),
            "min_cvss": scored_path["min_cvss"],
            "max_cvss": scored_path["max_cvss"],
            "steps": scored_path["steps"],
        })

    output = {
        "nodes": nodes,
        "edges": edges,
        "attack_paths": serialized_paths,
        "stats": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "total_paths": len(paths),
        },
        "counterfactuals": counterfactuals or [],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output, indent=2, ensure_ascii=False))
    print(f"[graph_builder] Export JSON → {output_path}")
