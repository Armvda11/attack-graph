"""
scorer.py — Scoring probabiliste des chemins d'attaque et analyse contrefactuelle.

Métriques :
    - exploit_prob(edge)  : probabilité d'exploitation calculée depuis le vecteur CVSS 3.x
                            P = (8.22 × AV × AC × PR × UI) / MAX_EXPLOITABILITY
    - path_probability    : produit des probabilités d'exploitation le long du chemin
                            P(chemin) = ∏ P(exploit_i) — probabilité que TOUTES les étapes réussissent
    - risk_score(path)    : path_probability × sévérité_max — synthèse risque × impact
    - counterfactual      : simulation du patchage d'une CVE → réduction de surface d'attaque
    - chokepoints         : hôtes dont la suppression bloque le plus de chemins
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

import networkx as nx

if TYPE_CHECKING:
    pass

# ── Constantes CVSS 3.x ──────────────────────────────────────────────────────
# Poids officiels CVSS 3.1 (FIRST.org specification)

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}    # Attack Vector
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}                            # Attack Complexity
_PR_WEIGHTS_U = {"N": 0.85, "L": 0.62, "H": 0.27}              # Privileges Required (Scope: Unchanged)
_PR_WEIGHTS_C = {"N": 0.85, "L": 0.50, "H": 0.50}              # Privileges Required (Scope: Changed)
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}                            # User Interaction

# Score d'exploitabilité maximal : AV:N, AC:L, PR:N, UI:N → 8.22 × 0.85 × 0.77 × 0.85 × 0.85
_MAX_EXPLOITABILITY = 8.22 * 0.85 * 0.77 * 0.85 * 0.85  # ≈ 3.887


def parse_cvss_vector(vector: str) -> dict[str, str]:
    """
    Parse un vecteur CVSS 3.x et retourne un dict de métriques.
    Exemple : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'
    → {'AV': 'N', 'AC': 'L', 'PR': 'N', 'UI': 'N', 'S': 'C', ...}
    """
    if not vector or not vector.startswith("CVSS:"):
        return {}
    parts = vector.split("/")[1:]  # Ignore 'CVSS:3.x'
    result = {}
    for part in parts:
        if ":" in part:
            k, v = part.split(":", 1)
            result[k] = v
    return result


def cvss_vector_to_exploit_prob(vector: str) -> float:
    """
    Calcule la probabilité d'exploitation à partir d'un vecteur CVSS 3.x.

    Formule officielle CVSS 3.x :
        ExploitabilityScore = 8.22 × AV × AC × PR × UI
        P(exploit) = ExploitabilityScore / MAX_EXPLOITABILITY  ∈ [0, 1]

    Exemple : AV:N/AC:L/PR:N/UI:N → P ≈ 1.0 (attaque réseau, complexité faible, sans privilèges)
              AV:L/AC:H/PR:H/UI:R → P ≈ 0.097 (accès local, complexité haute, interaction requise)
    """
    metrics = parse_cvss_vector(vector)
    if not metrics:
        return 0.5  # Valeur par défaut si vecteur absent

    av = _AV_WEIGHTS.get(metrics.get("AV", "N"), 0.85)
    ac = _AC_WEIGHTS.get(metrics.get("AC", "L"), 0.77)
    scope = metrics.get("S", "U")
    pr_table = _PR_WEIGHTS_C if scope == "C" else _PR_WEIGHTS_U
    pr = pr_table.get(metrics.get("PR", "N"), 0.85)
    ui = _UI_WEIGHTS.get(metrics.get("UI", "N"), 0.85)

    exploit_score = 8.22 * av * ac * pr * ui
    return round(min(exploit_score / _MAX_EXPLOITABILITY, 1.0), 4)


def score_path(G: nx.DiGraph, path: list[str]) -> dict:
    """
    Calcule le score de risque d'un chemin d'attaque.

    Métriques calculées :
      - path_probability : ∏ P(exploit_i) — probabilité que TOUTES les étapes réussissent
                           Utilise les probabilités CVSS 3.x par arête (pas cvss/10 naïf)
      - risk_score       : path_probability × (max_cvss / 10) — synthèse probabilité × gravité
                           Un score de 1.0 = toutes les étapes sont certaines + CVSS 10 partout
      - min/max_cvss     : plage de sévérité des CVEs impliquées
    """
    if len(path) < 2:
        return {
            "path": path,
            "length": 0,
            "risk_score": 0.0,
            "path_probability": 0.0,
            "min_cvss": 0.0,
            "max_cvss": 0.0,
            "steps": [],
        }

    cvss_values = []
    exploit_probs = []
    step_details = []

    for i in range(len(path) - 1):
        src, dst = path[i], path[i + 1]
        edge_data = G.edges[src, dst]
        cvss = edge_data.get("cvss", 0.0)
        prob = edge_data.get("exploit_prob", cvss / 10.0)  # fallback si absent
        cvss_values.append(cvss)
        exploit_probs.append(prob)
        step_details.append({
            "from": src,
            "to": dst,
            "vuln_id": edge_data.get("vuln_id", ""),
            "technique_ids": edge_data.get("technique_ids", []),
            "cvss": cvss,
            "exploit_prob": round(prob, 4),
            "description": edge_data.get("description", ""),
        })

    # P(chemin réussit) = produit des probabilités d'exploitation par étape
    path_probability = math.prod(exploit_probs)

    # risk_score = probabilité du chemin × gravité maximale normalisée
    max_cvss = max(cvss_values) if cvss_values else 0.0
    risk_score = path_probability * (max_cvss / 10.0)

    return {
        "path": path,
        "length": len(path) - 1,
        "risk_score": round(risk_score, 4),
        "path_probability": round(path_probability, 4),
        "min_cvss": min(cvss_values) if cvss_values else 0.0,
        "max_cvss": max_cvss,
        "steps": step_details,
    }


def score_all_paths(G: nx.DiGraph, paths: list[list[str]]) -> list[dict]:
    """Score tous les chemins et les trie par risk_score décroissant."""
    scored = [score_path(G, path) for path in paths]
    scored.sort(key=lambda x: x["risk_score"], reverse=True)
    return scored


def find_shortest_path(
    G: nx.DiGraph,
    source: str = "state_internet_none",
    target_privilege: str = "domain_admin",
) -> list[str] | None:
    """Retourne le chemin le plus court (en nombre d'étapes) vers un domain_admin."""
    targets = [
        n for n, d in G.nodes(data=True)
        if d.get("privilege") == target_privilege and d.get("is_crown_jewel", False)
    ]

    best = None
    best_len = float("inf")

    for target in targets:
        try:
            path = nx.shortest_path(G, source=source, target=target)
            if len(path) < best_len:
                best = path
                best_len = len(path)
        except nx.NetworkXNoPath:
            pass

    return best


def compute_chokepoints(
    G: nx.DiGraph,
    paths: list[list[str]],
    top_n: int = 5,
) -> list[dict]:
    """
    Identifie les nœuds (hôtes) qui sont des chokepoints :
    leur suppression réduirait le plus grand nombre de chemins d'attaque.
    Retourne les top_n hôtes les plus critiques.
    """
    host_count: dict[str, int] = {}
    total = len(paths)

    for path in paths:
        seen = set()
        for node_id in path[1:]:  # Ignore le nœud internet source
            host = G.nodes[node_id].get("host_id", "")
            if host and host not in seen:
                seen.add(host)
                host_count[host] = host_count.get(host, 0) + 1

    chokepoints = [
        {
            "host_id": host,
            "paths_through": count,
            "criticality": round(count / total, 3) if total > 0 else 0.0,
        }
        for host, count in sorted(host_count.items(), key=lambda x: -x[1])
    ]

    return chokepoints[:top_n]


def simulate_patch(
    G: nx.DiGraph,
    all_paths: list[list[str]],
    cve_id: str,
    source: str = "state_internet_none",
) -> dict:
    """
    Analyse contrefactuelle : que se passe-t-il si on patche la CVE cve_id ?

    Algorithme :
      1. Retirer du graphe toutes les arêtes qui utilisent cve_id
      2. Recompter les chemins vers les crown jewels dans le graphe purgé
      3. Calculer la réduction de surface d'attaque

    Retourne un dict avec le nombre de chemins bloqués et le % de réduction.
    """
    G_patched = G.copy()
    edges_removed = [
        (u, v)
        for u, v, d in G.edges(data=True)
        if d.get("vuln_id") == cve_id
    ]
    G_patched.remove_edges_from(edges_removed)

    targets = [
        n for n, d in G.nodes(data=True)
        if d.get("privilege") == "domain_admin" and d.get("is_crown_jewel", False)
    ]

    remaining: list[list[str]] = []
    if source in G_patched:
        for target in targets:
            try:
                for path in nx.all_simple_paths(G_patched, source=source, target=target, cutoff=8):
                    remaining.append(path)
            except nx.NetworkXNoPath:
                pass

    before = len(all_paths)
    after = len(remaining)
    blocked = before - after

    return {
        "cve_id": cve_id,
        "edges_removed": len(edges_removed),
        "paths_before": before,
        "paths_after": after,
        "paths_blocked": blocked,
        "pct_reduction": round(blocked / before * 100, 1) if before > 0 else 0.0,
    }


def counterfactual_analysis(
    G: nx.DiGraph,
    all_paths: list[list[str]],
    top_n: int = 6,
) -> list[dict]:
    """
    Effectue une analyse contrefactuelle pour chaque CVE présente dans le graphe.
    Identifie les CVEs dont le patchage aurait le plus grand impact sur la surface d'attaque.

    Retourne la liste triée par réduction décroissante (% de chemins bloqués).
    """
    # Collecter toutes les CVEs distinctes dans le graphe
    cve_ids = {
        d["vuln_id"]
        for _, _, d in G.edges(data=True)
        if d.get("vuln_id")
    }

    results = [simulate_patch(G, all_paths, cve_id) for cve_id in cve_ids]
    results.sort(key=lambda x: (-x["pct_reduction"], -x["paths_blocked"]))
    return results[:top_n]

