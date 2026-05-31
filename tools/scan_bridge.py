#!/usr/bin/env python3
"""
scan_bridge.py -- Convertit les resultats Trivy + labels Docker en fichiers
utilisables par le pipeline attack-graph.

Lit :
    scan_results/{host_id}_trivy.json   (sortie Trivy)
    scan_results/{host_id}_labels.json  (labels Docker + declared CVEs)

Produit :
    data/vulnerabilities_scanned.json   (remplace vulnerabilities.json)
    data/network_topology_scanned.yaml  (copie de topology avec cves: auto)

Enrichissement optionnel via API NVD v2 :
    export NVD_API_KEY=xxx   (optionnel, accelere les requetes)

Usage :
    python tools/scan_bridge.py
    python tools/scan_bridge.py --topology data/scenarios/hospital.yaml
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCAN_RESULTS_DIR = ROOT / "scan_results"
DEFAULT_TOPOLOGY = ROOT / "data" / "network_topology.yaml"
VULN_REFERENCE = ROOT / "data" / "vulnerabilities.json"

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
NVD_DELAY = 1.0 if NVD_API_KEY else 6.5  # rate limiting


# ── Extraction des CVEs depuis Trivy JSON ─────────────────────────────────────

def extract_trivy_cves(trivy_path: Path) -> list[dict]:
    """Parse la sortie Trivy et retourne [{cve_id, severity, cvss, installed_version, pkg_name}]."""
    if not trivy_path.exists():
        return []

    data = json.loads(trivy_path.read_text(encoding="utf-8"))

    results: list[dict] = []
    seen = set()

    # Trivy v0.50+ format
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cve_id = vuln.get("VulnerabilityID", "")
            if not cve_id.startswith("CVE-") or cve_id in seen:
                continue
            seen.add(cve_id)

            cvss_score = 0.0
            cvss_vector = ""
            # Extraire le score CVSS le plus pertinent
            cvss_data = vuln.get("CVSS", {})
            for source in ["nvd", "redhat", "ghsa"]:
                if source in cvss_data:
                    v3 = cvss_data[source].get("V3Score", 0)
                    vec = cvss_data[source].get("V3Vector", "")
                    if v3 > cvss_score:
                        cvss_score = v3
                        cvss_vector = vec

            results.append({
                "cve_id": cve_id,
                "severity": vuln.get("Severity", "UNKNOWN"),
                "cvss": cvss_score,
                "cvss_vector": cvss_vector,
                "title": vuln.get("Title", ""),
                "description": vuln.get("Description", ""),
                "pkg_name": vuln.get("PkgName", ""),
                "installed_version": vuln.get("InstalledVersion", ""),
                "references": vuln.get("References", [])[:3],
            })

    return results


def extract_labels_cves(labels_path: Path) -> list[str]:
    """Extrait les CVEs declarees depuis le fichier labels JSON."""
    if not labels_path.exists():
        return []
    data = json.loads(labels_path.read_text(encoding="utf-8"))

    cves = list(data.get("declared_cves", []))

    # Labels Docker org.opencontainers.vuln.CVE-*
    for key in data.get("docker_labels", {}):
        if key.startswith("org.opencontainers.vuln.CVE-"):
            cve_id = key.replace("org.opencontainers.vuln.", "")
            if cve_id not in cves:
                cves.append(cve_id)

    return cves


# ── Enrichissement NVD ────────────────────────────────────────────────────────

def fetch_nvd_cve(cve_id: str) -> dict | None:
    """Interroge l'API NVD v2 pour un CVE et retourne les metadonnees."""
    try:
        import requests
    except ImportError:
        return None

    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:
        resp = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=15,
        )
        if resp.status_code != 200:
            print(f"  [NVD] {cve_id} : HTTP {resp.status_code}")
            return None

        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None

        cve_data = vulns[0].get("cve", {})
        metrics = cve_data.get("metrics", {})

        # CVSS v3.1
        cvss_score = 0.0
        cvss_vector = ""
        for m in metrics.get("cvssMetricV31", []) + metrics.get("cvssMetricV30", []):
            cd = m.get("cvssData", {})
            score = cd.get("baseScore", 0)
            if score > cvss_score:
                cvss_score = score
                cvss_vector = cd.get("vectorString", "")

        # Description
        desc = ""
        for d in cve_data.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        return {
            "cvss": cvss_score,
            "cvss_vector": cvss_vector,
            "description": desc,
        }

    except Exception as e:
        print(f"  [NVD] {cve_id} erreur : {e}")
        return None


# ── Inference type / privilege depuis CVSS ────────────────────────────────────

def infer_vuln_properties(cvss_vector: str, cvss: float) -> dict:
    """Infere type, privilege_required, privilege_gained depuis le vecteur CVSS."""
    props: dict = {
        "type": ["RCE"],
        "privilege_required": "none",
        "privilege_gained": "user",
        "attack_vector": "network",
    }

    if not cvss_vector:
        return props

    parts = {p.split(":")[0]: p.split(":")[1] for p in cvss_vector.split("/") if ":" in p}

    # Attack Vector
    av = parts.get("AV", "N")
    props["attack_vector"] = {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}.get(av, "network")

    # Privileges Required
    pr = parts.get("PR", "N")
    props["privilege_required"] = {"N": "none", "L": "user", "H": "db_admin"}.get(pr, "none")

    # Scope + Impact → type inference
    scope = parts.get("S", "U")
    ci = parts.get("C", "N")
    ii = parts.get("I", "N")

    if ci == "H" and ii == "H":
        props["type"] = ["RCE"]
        props["privilege_gained"] = "user" if pr == "N" else "local_admin"
    elif ii == "H" and ci != "H":
        props["type"] = ["privesc"]
        props["privilege_gained"] = "local_admin"
    elif ci == "H" and ii == "N":
        props["type"] = ["info_disclosure"]
        props["privilege_gained"] = "credential"
    else:
        props["type"] = ["RCE"]

    if scope == "C" and cvss >= 9.0:
        props["privilege_gained"] = "local_admin" if pr == "N" else "domain_admin"

    return props


# ── Construction des fichiers de sortie ───────────────────────────────────────

KNOWN_VULNS_OVERRIDE = {
    # CVEs dont les proprietes doivent etre forcees car l'inference CVSS ne suffit pas
    "CVE-2020-1472": {
        "name": "Zerologon",
        "type": ["privesc", "auth_bypass"],
        "privilege_required": "network_access",
        "privilege_gained": "domain_admin",
        "mitre_techniques": ["T1210", "T1558"],
    },
    "CVE-2021-42278": {
        "name": "sAMAccountName Spoofing (noPac)",
        "type": ["privesc"],
        "privilege_required": "user",
        "privilege_gained": "domain_admin",
        "mitre_techniques": ["T1558.004", "T1134"],
    },
    "CVE-2021-34527": {
        "name": "PrintNightmare",
        "type": ["RCE", "privesc"],
        "privilege_required": "user",
        "privilege_gained": "local_admin",
        "mitre_techniques": ["T1547.012", "T1068"],
    },
    "CVE-2020-0796": {
        "name": "SMBGhost",
        "type": ["RCE"],
        "privilege_required": "none",
        "privilege_gained": "local_admin",
        "mitre_techniques": ["T1210"],
    },
    "CVE-2021-44228": {
        "name": "Log4Shell",
        "type": ["RCE"],
        "privilege_required": "none",
        "privilege_gained": "user",
        "mitre_techniques": ["T1190", "T1059.004"],
    },
    "CVE-2021-41773": {
        "name": "Apache Path Traversal + RCE",
        "type": ["RCE", "path_traversal"],
        "privilege_required": "none",
        "privilege_gained": "user",
        "mitre_techniques": ["T1190", "T1083"],
    },
    "CVE-2022-22965": {
        "name": "Spring4Shell",
        "type": ["RCE"],
        "privilege_required": "none",
        "privilege_gained": "user",
        "mitre_techniques": ["T1190"],
    },
    "CVE-2019-10149": {
        "name": "Exim RCE",
        "type": ["RCE"],
        "privilege_required": "none",
        "privilege_gained": "user",
        "mitre_techniques": ["T1190"],
    },
    "CVE-2016-6210": {
        "name": "OpenSSH User Enumeration",
        "type": ["info_disclosure"],
        "privilege_required": "none",
        "privilege_gained": "credential",
        "mitre_techniques": ["T1110", "T1592"],
    },
    "CVE-2021-27928": {
        "name": "MariaDB/MySQL RCE via wsrep",
        "type": ["RCE"],
        "privilege_required": "db_admin",
        "privilege_gained": "user",
        "mitre_techniques": ["T1059.004"],
    },
}


def build_outputs(
    topology_path: Path,
    host_cves: dict[str, list[str]],
    cve_details: dict[str, dict],
) -> None:
    """Genere vulnerabilities_scanned.json et network_topology_scanned.yaml."""

    # ── vulnerabilities_scanned.json
    vulns_list = []
    for cve_id, details in sorted(cve_details.items()):
        override = KNOWN_VULNS_OVERRIDE.get(cve_id, {})

        # Inferer les proprietes depuis CVSS si pas d'override
        inferred = infer_vuln_properties(
            details.get("cvss_vector", ""),
            details.get("cvss", 0),
        )

        entry = {
            "id": cve_id,
            "name": override.get("name", details.get("title", cve_id)),
            "description": details.get("description", ""),
            "cvss": details.get("cvss", 0),
            "cvss_vector": details.get("cvss_vector", ""),
            "type": override.get("type", inferred["type"]),
            "privilege_required": override.get("privilege_required", inferred["privilege_required"]),
            "privilege_gained": override.get("privilege_gained", inferred["privilege_gained"]),
            "attack_vector": inferred["attack_vector"],
            "mitre_techniques": override.get("mitre_techniques", []),
            "references": details.get("references", []),
            "source": details.get("source", "trivy"),
        }
        vulns_list.append(entry)

    vuln_path = ROOT / "data" / "vulnerabilities_scanned.json"
    vuln_path.write_text(
        json.dumps({"vulnerabilities": vulns_list}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"  Ecrit : {vuln_path} ({len(vulns_list)} CVEs)")

    # ── network_topology_scanned.yaml
    topo = yaml.safe_load(topology_path.read_text(encoding="utf-8"))

    for host in topo.get("hosts", []):
        host_id = host["id"]
        scanned = host_cves.get(host_id, [])
        # Garder uniquement les CVEs qui sont dans notre base enrichie
        host["cves"] = [c for c in scanned if c in cve_details]

    topo_path = ROOT / "data" / "network_topology_scanned.yaml"
    topo_path.write_text(
        yaml.dump(topo, default_flow_style=False, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    print(f"  Ecrit : {topo_path}")


# ── Pipeline principal ────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Bridge scan Trivy → pipeline attack-graph")
    parser.add_argument("--topology", "-t", default=str(DEFAULT_TOPOLOGY))
    parser.add_argument("--no-nvd", action="store_true", help="Skip NVD API enrichment")
    args = parser.parse_args()

    topology_path = Path(args.topology)
    if not topology_path.exists():
        print(f"Erreur : {topology_path} introuvable")
        sys.exit(1)

    if not SCAN_RESULTS_DIR.exists():
        print(f"Erreur : {SCAN_RESULTS_DIR} introuvable. Lancez scan_runner.py d'abord.")
        sys.exit(1)

    print(f"\n{'='*60}")
    print(f"  SCAN BRIDGE — fusion Trivy + labels + NVD")
    print(f"{'='*60}\n")

    # Charger le vulnerabilities.json de reference (fallback)
    ref_vulns: dict[str, dict] = {}
    if VULN_REFERENCE.exists():
        ref_data = json.loads(VULN_REFERENCE.read_text(encoding="utf-8"))
        for v in ref_data.get("vulnerabilities", []):
            ref_vulns[v["id"]] = v

    # Collecter les CVEs par hote
    host_cves: dict[str, list[str]] = {}
    all_cve_details: dict[str, dict] = {}

    # Lire les scans Trivy
    for trivy_file in sorted(SCAN_RESULTS_DIR.glob("*_trivy.json")):
        host_id = trivy_file.stem.replace("_trivy", "")
        trivy_cves = extract_trivy_cves(trivy_file)

        # Lire les labels/declared
        labels_file = SCAN_RESULTS_DIR / f"{host_id}_labels.json"
        declared_ids = extract_labels_cves(labels_file)

        # Fusionner
        cve_ids = list({c["cve_id"] for c in trivy_cves} | set(declared_ids))
        host_cves[host_id] = sorted(cve_ids)

        print(f"  {host_id:20s} : {len(trivy_cves)} Trivy + {len(declared_ids)} declared = {len(cve_ids)} total")

        # Stocker les details Trivy
        for tc in trivy_cves:
            cid = tc["cve_id"]
            if cid not in all_cve_details:
                all_cve_details[cid] = {
                    "cvss": tc["cvss"],
                    "cvss_vector": tc["cvss_vector"],
                    "title": tc["title"],
                    "description": tc["description"],
                    "references": tc["references"],
                    "source": "trivy",
                }

        # Declared CVEs → chercher dans la reference ou enrichir via NVD
        for cid in declared_ids:
            if cid not in all_cve_details:
                all_cve_details[cid] = {
                    "cvss": 0,
                    "cvss_vector": "",
                    "title": cid,
                    "description": "",
                    "references": [],
                    "source": "declared",
                }

    # Enrichir via les donnees de reference locale
    for cid in list(all_cve_details.keys()):
        if cid in ref_vulns:
            ref = ref_vulns[cid]
            det = all_cve_details[cid]
            if not det["cvss_vector"] and ref.get("cvss_vector"):
                det["cvss_vector"] = ref["cvss_vector"]
            if not det["cvss"] and ref.get("cvss"):
                det["cvss"] = ref["cvss"]
            if not det["description"] and ref.get("description"):
                det["description"] = ref["description"]
            det["references"] = det["references"] or ref.get("references", [])

    # Enrichir via NVD API (pour les CVEs sans score CVSS)
    if not args.no_nvd:
        missing = [cid for cid, d in all_cve_details.items() if not d.get("cvss_vector")]
        if missing:
            print(f"\n  Enrichissement NVD pour {len(missing)} CVEs...")
            for cid in missing:
                nvd = fetch_nvd_cve(cid)
                if nvd:
                    det = all_cve_details[cid]
                    det["cvss"] = det["cvss"] or nvd.get("cvss", 0)
                    det["cvss_vector"] = det["cvss_vector"] or nvd.get("cvss_vector", "")
                    det["description"] = det["description"] or nvd.get("description", "")
                    print(f"    {cid} : CVSS {nvd.get('cvss', '?')}")
                time.sleep(NVD_DELAY)

    # Generer les fichiers
    print()
    build_outputs(topology_path, host_cves, all_cve_details)

    print(f"\n{'='*60}")
    print(f"  Bridge termine — {len(all_cve_details)} CVEs uniques, {len(host_cves)} hotes")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
