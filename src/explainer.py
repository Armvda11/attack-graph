"""
explainer.py -- Generation du rapport d'analyse.
"""

from __future__ import annotations


def explain_path(scored_path: dict, path_rank: int = 1) -> str:
    """Resume un chemin d'attaque."""
    steps = scored_path["steps"]
    length = scored_path["length"]

    lines = []
    lines.append(f"  Chemin #{path_rank} ({length} etapes)")
    lines.append("")

    for i, step in enumerate(steps, start=1):
        src = step["from"].replace("state_", "").rsplit("_", 1)[0]
        dst = step["to"].replace("state_", "").rsplit("_", 1)[0]
        vuln = step["vuln_id"]
        cvss = step["cvss"]
        desc = step.get("description", "")
        # Tronquer la description
        if len(desc) > 80:
            desc = desc[:77] + "..."
        lines.append(f"    {i}. {src} --> {dst}")
        lines.append(f"       {vuln} (CVSS {cvss}) : {desc}")
        lines.append("")

    return "\n".join(lines)


def explain_chokepoints(chokepoints: list[dict]) -> str:
    """Liste les noeuds critiques."""
    lines = ["  Noeuds critiques (present dans le plus de chemins) :", ""]

    for rank, cp in enumerate(chokepoints, start=1):
        pct = cp["criticality"] * 100
        lines.append(
            f"    {rank}. {cp['host_id']:<20} {pct:.0f}% des chemins ({cp['paths_through']})"
        )

    lines.append("")
    return "\n".join(lines)


def explain_counterfactuals(counterfactuals: list[dict]) -> str:
    """Resume l'analyse contrefactuelle."""
    lines = ["  Simulation de patchage (quelle CVE corriger en priorite) :", ""]

    for rank, cf in enumerate(counterfactuals, start=1):
        pct = cf["pct_reduction"]
        lines.append(
            f"    {rank}. Patcher {cf['cve_id']:<18} bloque {cf['paths_blocked']}/{cf['paths_before']} chemins ({pct:.0f}%)"
        )

    if counterfactuals:
        top = counterfactuals[0]
        lines.append("")
        lines.append(f"  --> Priorite : corriger {top['cve_id']} en premier ({top['pct_reduction']:.0f}% de reduction)")

    lines.append("")
    return "\n".join(lines)


def generate_full_report(
    scored_paths: list[dict],
    chokepoints: list[dict],
    counterfactuals: list[dict] | None = None,
    top_n: int = 5,
) -> str:
    """Genere le rapport complet."""
    report = []

    n = len(scored_paths)
    report.append(f"{'=' * 60}")
    report.append(f"  RAPPORT D'ANALYSE -- GRAPHE D'ATTAQUE")
    report.append(f"  {n} chemin(s) identifies vers le Domain Controller")
    report.append(f"{'=' * 60}")
    report.append("")

    if not scored_paths:
        report.append("  Aucun chemin d'attaque trouve.")
        return "\n".join(report)

    # Chemins
    report.append("-" * 60)
    report.append("  CHEMINS D'ATTAQUE")
    report.append("-" * 60)
    report.append("")
    for rank, path in enumerate(scored_paths[:top_n], start=1):
        report.append(explain_path(path, rank))

    # Chokepoints
    report.append("-" * 60)
    report.append("  ANALYSE")
    report.append("-" * 60)
    report.append("")
    report.append(explain_chokepoints(chokepoints))

    # Contrefactuels
    if counterfactuals:
        report.append(explain_counterfactuals(counterfactuals))

    return "\n".join(report)

