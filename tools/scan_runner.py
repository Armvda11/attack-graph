#!/usr/bin/env python3
"""
scan_runner.py -- Build les images Docker et lance Trivy sur chacune.

Trivy est execute via son image Docker officielle (aquasecurity/trivy).
Aucune installation locale n'est necessaire — seul Docker est requis.

Usage :
    python tools/scan_runner.py
    python tools/scan_runner.py --topology data/scenarios/hospital.yaml
"""

from __future__ import annotations

TRIVY_IMAGE = "aquasec/trivy:0.62.1"

import argparse
import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCAN_RESULTS_DIR = ROOT / "scan_results"
DEFAULT_TOPOLOGY = ROOT / "data" / "network_topology.yaml"
IMAGE_MAP_PATH = ROOT / "data" / "image_map.yaml"


def run_cmd(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    print(f"  $ {' '.join(cmd)}")
    return subprocess.run(cmd, check=check, capture_output=capture, text=True)


def resolve_host_images(topology_path: Path) -> list[dict]:
    """Retourne la liste [{host_id, images: [{image_tag, build_context?}], scan_mode, declared_cves}]."""
    topo = yaml.safe_load(topology_path.read_text(encoding="utf-8"))
    imap = yaml.safe_load(IMAGE_MAP_PATH.read_text(encoding="utf-8"))
    svc_map = imap.get("services", {})
    host_overrides = imap.get("host_overrides", {})

    result = []
    for host in topo.get("hosts", []):
        host_id = host["id"]
        override = host_overrides.get(host_id, {})
        declared_cves = list(override.get("declared_cves", []))

        images: list[dict] = []
        seen_tags: set[str] = set()

        for svc in host.get("services", []):
            svc_name = svc["name"]
            svc_version = svc.get("version", "")
            entry = (svc_map.get(svc_name) or {}).get(svc_version)
            if not entry:
                continue

            mode = entry.get("scan_mode", "skip")
            if mode in ("declared", "skip"):
                continue

            # trivy-scannable
            img_info: dict = {"svc_name": svc_name}
            if entry.get("dockerfile"):
                img_info["build_context"] = str(ROOT / entry["dockerfile"])
                img_info["image_tag"] = f"attck-{host_id}-{svc_name}:scan"
            elif entry.get("image"):
                img_info["image_tag"] = entry["image"]
            else:
                continue
            if img_info["image_tag"] in seen_tags:
                continue
            seen_tags.add(img_info["image_tag"])
            images.append(img_info)

        # Hote avec uniquement des declared CVEs et aucune image trivy
        if not images and declared_cves:
            images.append({
                "svc_name": "stub",
                "build_context": str(ROOT / "dockerfiles" / "windows-stub"),
                "image_tag": f"attck-{host_id}-stub:scan",
            })

        if images:
            result.append({
                "host_id": host_id,
                "images": images,
                "declared_cves": declared_cves,
            })
    return result


def build_image(image_tag: str, build_context: str) -> bool:
    """Build une image Docker depuis un Dockerfile."""
    dockerfile = Path(build_context) / "Dockerfile"
    if not dockerfile.exists():
        print(f"  [SKIP] Dockerfile introuvable : {dockerfile}")
        return False

    ret = run_cmd(
        ["docker", "build", "-t", image_tag, "-f", str(dockerfile), str(ROOT)],
        check=False,
    )
    return ret.returncode == 0


def pull_image(image_tag: str) -> bool:
    """Pull une image officielle."""
    ret = run_cmd(["docker", "pull", image_tag], check=False)
    return ret.returncode == 0


def trivy_scan(image_tag: str, output_path: Path) -> bool:
    """Lance Trivy via Docker pour scanner une image.

    Utilise l'image officielle aquasecurity/trivy montee avec
    le socket Docker pour acceder aux images locales.
    """
    # Trivy dans Docker : on monte le socket Docker + le cache Trivy
    trivy_cache = ROOT / ".trivy-cache"
    trivy_cache.mkdir(exist_ok=True)

    ret = run_cmd(
        [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{trivy_cache}:/root/.cache/",
            TRIVY_IMAGE,
            "image", "--format", "json",
            "--severity", "HIGH,CRITICAL",
            "--scanners", "vuln",
            image_tag,
        ],
        check=False, capture=True,
    )
    if ret.returncode != 0:
        print(f"  [WARN] Trivy exit code {ret.returncode} pour {image_tag}")
        if ret.stderr:
            print(f"  {ret.stderr[:300]}")

    # Trivy ecrit le JSON sur stdout
    if ret.stdout:
        output_path.write_text(ret.stdout, encoding="utf-8")
        return True
    return False


def docker_inspect_labels(image_tag: str) -> dict[str, str]:
    """Extrait les OCI LABELs d'une image Docker."""
    ret = run_cmd(
        ["docker", "inspect", "--format", "{{json .Config.Labels}}", image_tag],
        check=False, capture=True,
    )
    if ret.returncode != 0 or not ret.stdout.strip():
        return {}
    try:
        labels = json.loads(ret.stdout.strip())
        return labels if isinstance(labels, dict) else {}
    except json.JSONDecodeError:
        return {}


def main() -> None:
    parser = argparse.ArgumentParser(description="Build et scanne les images Docker avec Trivy")
    parser.add_argument("--topology", "-t", default=str(DEFAULT_TOPOLOGY))
    args = parser.parse_args()

    topology_path = Path(args.topology)
    if not topology_path.exists():
        print(f"Erreur : {topology_path} introuvable")
        sys.exit(1)

    # Verifier que Docker est disponible
    ret = subprocess.run(["which", "docker"], capture_output=True)
    if ret.returncode != 0:
        print("Erreur : 'docker' non trouve. Seul Docker est requis (Trivy tourne dans un container).")
        sys.exit(1)

    # Pull l'image Trivy une seule fois
    print(f"  Pull image Trivy : {TRIVY_IMAGE}")
    subprocess.run(["docker", "pull", TRIVY_IMAGE], check=False, capture_output=True)

    SCAN_RESULTS_DIR.mkdir(exist_ok=True)
    hosts = resolve_host_images(topology_path)

    print(f"\n{'='*60}")
    print(f"  SCAN RUNNER — {len(hosts)} hotes a scanner")
    print(f"{'='*60}\n")

    summary: list[dict] = []

    for h in hosts:
        host_id = h["host_id"]
        images = h["images"]

        print(f"\n--- {host_id} ({len(images)} image(s)) ---")

        all_trivy_results: list[Path] = []

        for img in images:
            image_tag = img["image_tag"]
            build_ctx = img.get("build_context")

            print(f"  Image: {image_tag}")

            # Build ou pull
            if build_ctx:
                ok = build_image(image_tag, build_ctx)
            else:
                ok = pull_image(image_tag)

            if not ok:
                print(f"  [FAIL] Image non disponible : {image_tag}")
                continue

            # Scan Trivy
            svc_name = img.get("svc_name", "main")
            trivy_path = SCAN_RESULTS_DIR / f"{host_id}_{svc_name}_trivy.json"
            trivy_ok = trivy_scan(image_tag, trivy_path)
            if trivy_ok:
                all_trivy_results.append(trivy_path)
                print(f"  [OK] {trivy_path.name}")

        # Fusionner les resultats Trivy en un seul fichier par hote
        merged_path = SCAN_RESULTS_DIR / f"{host_id}_trivy.json"
        merged = {"Results": []}
        for tp in all_trivy_results:
            try:
                data = json.loads(tp.read_text(encoding="utf-8"))
                merged["Results"].extend(data.get("Results", []))
            except (json.JSONDecodeError, KeyError):
                pass
        merged_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")

        # Labels Docker (depuis la premiere image buildee)
        first_tag = images[0]["image_tag"] if images else ""
        labels = docker_inspect_labels(first_tag) if first_tag else {}
        labels_path = SCAN_RESULTS_DIR / f"{host_id}_labels.json"
        labels_data = {
            "host_id": host_id,
            "images": [img["image_tag"] for img in images],
            "docker_labels": labels,
            "declared_cves": h.get("declared_cves", []),
        }
        labels_path.write_text(json.dumps(labels_data, indent=2), encoding="utf-8")

        summary.append({"host_id": host_id, "status": "ok", "trivy": str(merged_path)})

    # Ecrire le manifeste
    manifest_path = SCAN_RESULTS_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\n{'='*60}")
    print(f"  Scan termine — {sum(1 for s in summary if s['status'] == 'ok')}/{len(summary)} reussis")
    print(f"  Resultats : {SCAN_RESULTS_DIR}/")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
