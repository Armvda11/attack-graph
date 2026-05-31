"""
main.py -- Point d'entree du pipeline attack-graph.

Usage :
    uv run main.py                          # scenario par defaut (corpnet)
    uv run main.py --scenario hospital      # scenario hopital
    uv run main.py --topology mon_reseau.yaml  # fichier YAML personnalise
    uv run main.py --list                   # lister les scenarios disponibles
    uv run main.py --help
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent
SCENARIOS_DIR = ROOT / "data" / "scenarios"

# Ajout du dossier racine au path pour les imports relatifs
sys.path.insert(0, str(ROOT))

from src.loader import build_knowledge_graph, save_graph, apply_owl_reasoning
from src.loader import build_knowledge_graph as _build_kg  # keep reference
from src.rule_engine import RuleEngine
from src.graph_builder import (
    build_networkx_graph,
    find_attack_paths,
    compute_criticality,
    export_json,
)
from src.scorer import score_all_paths, find_shortest_path, compute_chokepoints, counterfactual_analysis
from src.explainer import generate_full_report


def list_scenarios() -> list[dict]:
    """Liste les scenarios disponibles dans data/scenarios/."""
    scenarios = []
    # Le scenario par defaut
    default_topo = ROOT / "data" / "network_topology.yaml"
    if default_topo.exists():
        scenarios.append({
            "name": "corpnet",
            "file": default_topo,
            "description": "Entreprise CorpNet -- DMZ, LAN, Active Directory (scenario par defaut)",
        })
    # Scenarios supplementaires dans data/scenarios/
    if SCENARIOS_DIR.exists():
        for f in sorted(SCENARIOS_DIR.glob("*.yaml")):
            import yaml
            header = yaml.safe_load(f.read_text())
            desc = header.get("description", f.stem)
            name = f.stem
            scenarios.append({"name": name, "file": f, "description": desc})
    return scenarios


def resolve_topology(args: argparse.Namespace) -> Path:
    """Determine le fichier de topologie a utiliser."""
    if args.topology:
        path = Path(args.topology)
        if not path.exists():
            print(f"Erreur : fichier introuvable : {path}")
            sys.exit(1)
        return path

    if args.scenario:
        # Chercher dans les scenarios
        for sc in list_scenarios():
            if sc["name"] == args.scenario:
                return sc["file"]
        print(f"Erreur : scenario '{args.scenario}' inconnu.")
        print("Scenarios disponibles :")
        for sc in list_scenarios():
            print(f"  {sc['name']:<15} {sc['description']}")
        sys.exit(1)

    # Par defaut : corpnet
    return ROOT / "data" / "network_topology.yaml"


def run_scan_pipeline(topology_path: Path) -> Path:
    """Execute le pipeline Docker + Trivy + NVD et retourne le YAML scanne."""
    import subprocess as _sp

    tools_dir = ROOT / "tools"
    python = sys.executable

    print("  [1/3] Generation docker-compose.yml...")
    _sp.run([python, str(tools_dir / "compose_gen.py"), "-t", str(topology_path)], check=True)

    print("  [2/3] Build + scan Trivy...")
    _sp.run([python, str(tools_dir / "scan_runner.py"), "-t", str(topology_path)], check=True)

    print("  [3/3] Bridge CVE + enrichissement NVD...")
    _sp.run([python, str(tools_dir / "scan_bridge.py"), "-t", str(topology_path)], check=True)

    scanned_topo = ROOT / "data" / "network_topology_scanned.yaml"
    scanned_vulns = ROOT / "data" / "vulnerabilities_scanned.json"
    if not scanned_topo.exists() or not scanned_vulns.exists():
        print("Erreur : le scan n'a pas produit les fichiers attendus.")
        sys.exit(1)

    return scanned_topo


def main(args: argparse.Namespace) -> None:
    # -- Gestion de --list
    if args.list:
        print("\nScenarios disponibles :\n")
        for sc in list_scenarios():
            marker = " (defaut)" if sc["name"] == "corpnet" else ""
            print(f"  {sc['name']:<15} {sc['description']}{marker}")
        print(f"\nUtilisation : uv run main.py --scenario <nom>")
        print(f"         ou : uv run main.py --topology mon_fichier.yaml\n")
        return

    output_dir = ROOT / "output"
    output_dir.mkdir(exist_ok=True)

    # -- Resoudre la topologie
    topology_path = resolve_topology(args)

    # -- Mode scan : pipeline Docker + Trivy
    if getattr(args, 'scan', False):
        print(f"\n  Mode SCAN active — detection automatique des CVEs")
        print(f"  Topologie source : {topology_path}\n")
        topology_path = run_scan_pipeline(topology_path)
        print(f"\n  Topologie scannee : {topology_path}")

    # -- Pipeline
    print(f"\n  Scenario : {topology_path.stem}")
    print(f"  Fichier  : {topology_path}\n")

    # 1. Knowledge Graph
    vuln_path = None
    if getattr(args, 'scan', False):
        scanned_vulns = ROOT / "data" / "vulnerabilities_scanned.json"
        if scanned_vulns.exists():
            vuln_path = scanned_vulns
    g = build_knowledge_graph(topology_path, vuln_path=vuln_path)

    # 2. Moteur de regles
    engine = RuleEngine(g)
    states, steps = engine.run()
    engine.write_to_graph(states, steps)

    # 3. Raisonnement OWL
    n_inferred = apply_owl_reasoning(g)

    # 4. Serialisation
    ttl_path = output_dir / "attack_graph.ttl"
    save_graph(g, ttl_path)

    # 5. Chemins d'attaque + scoring
    G = build_networkx_graph(states, steps, engine._hosts)
    paths = find_attack_paths(G, source_id="state_internet_none", target_privilege="domain_admin")
    scored_paths = score_all_paths(G, paths)
    criticality = compute_criticality(G, paths)
    chokepoints = compute_chokepoints(G, paths, top_n=5)
    counterfactuals = counterfactual_analysis(G, paths, top_n=6)

    # Export JSON + HTML
    json_path = output_dir / "graph_data.json"
    export_json(G, paths, scored_paths, criticality, json_path, counterfactuals)

    template_html = (ROOT / "ui" / "graph.html").read_text(encoding="utf-8")
    json_data = json_path.read_text(encoding="utf-8")
    inline_script = f"<script>const INLINE_DATA = {json_data};</script>\n"
    self_contained = template_html.replace(
        "\n<script>", f"\n{inline_script}\n<script>", 1
    )
    index_path = output_dir / "index.html"
    index_path.write_text(self_contained, encoding="utf-8")

    # 7. Rapport
    report = generate_full_report(scored_paths, chokepoints, counterfactuals, top_n=5)
    report_path = output_dir / "report.txt"
    report_path.write_text(report, encoding="utf-8")

    # -- Resultat lisible
    print("=" * 60)
    print(f"  RESULTATS")
    print("=" * 60)
    print(f"\n  Graphe de connaissances : {len(g)} triples")
    print(f"    dont {n_inferred} inferes par le raisonneur OWL")
    print(f"\n  Etats d'attaque decouverts : {len(states)}")
    print(f"  Etapes d'attaque derivees  : {len(steps)}")
    print(f"  Chemins vers le DC         : {len(paths)}")

    if scored_paths:
        best = scored_paths[0]
        print(f"\n  Chemin le plus risque :")
        for s in best["steps"]:
            src = s["from"].replace("state_", "").rsplit("_", 1)[0]
            dst = s["to"].replace("state_", "").rsplit("_", 1)[0]
            print(f"    {src} --[{s['vuln_id']}]--> {dst}")

    if counterfactuals:
        print(f"\n  Priorite de correction :")
        for i, cf in enumerate(counterfactuals[:3], 1):
            blocked = f"{cf['paths_blocked']}/{cf['paths_before']} chemins bloques"
            pct = f"-{cf['pct_reduction']:.0f}%"
            print(f"    {i}. Patcher {cf['cve_id']} : {pct} ({blocked})")

    print(f"\n  Fichiers generes :")
    print(f"    output/index.html   --> ouvrir dans un navigateur")
    print(f"    output/report.txt   --> rapport complet")
    print(f"    output/attack_graph.ttl")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="attack-graph -- Generateur de graphes d'attaque",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Exemples :
  uv run main.py                            Scenario par defaut (corpnet)
  uv run main.py --scenario hospital        Scenario hopital
  uv run main.py --topology mon_reseau.yaml Fichier YAML personnalise
  uv run main.py --list                     Lister les scenarios""",
    )
    parser.add_argument(
        "--scenario", "-s",
        help="Nom du scenario a utiliser (voir --list)",
    )
    parser.add_argument(
        "--topology", "-t",
        help="Chemin vers un fichier YAML de topologie reseau personnalise",
    )
    parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="Lister les scenarios disponibles",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Detecter les CVEs via Docker + Trivy (necessite docker et trivy)",
    )
    args = parser.parse_args()
    main(args)
