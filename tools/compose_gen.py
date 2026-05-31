#!/usr/bin/env python3
"""
compose_gen.py -- Genere un docker-compose.yml a partir de la topologie reseau
et du mapping image_map.yaml.

Usage :
    python tools/compose_gen.py
    python tools/compose_gen.py --topology data/scenarios/hospital.yaml
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TOPOLOGY = ROOT / "data" / "network_topology.yaml"
IMAGE_MAP_PATH = ROOT / "data" / "image_map.yaml"


def load_yamls(topology_path: Path) -> tuple[dict, dict]:
    topo = yaml.safe_load(topology_path.read_text(encoding="utf-8"))
    imap = yaml.safe_load(IMAGE_MAP_PATH.read_text(encoding="utf-8"))
    return topo, imap


def resolve_image(service_name: str, version: str, imap: dict) -> dict | None:
    """Retourne les infos image/dockerfile/scan_mode pour un service."""
    svc_map = imap.get("services", {})
    svc_entry = svc_map.get(service_name)
    if not svc_entry:
        return None
    version_entry = svc_entry.get(version)
    if not version_entry:
        return None
    return version_entry


def generate_compose(topology_path: Path) -> str:
    """Genere le contenu docker-compose.yml."""
    topo, imap = load_yamls(topology_path)
    host_overrides = imap.get("host_overrides", {})

    # Collecter les zones pour creer des reseaux
    zones = {z["id"]: z["label"] for z in topo.get("zones", [])}

    services_block: dict[str, dict] = {}
    networks_needed: set[str] = set()

    for host in topo.get("hosts", []):
        host_id = host["id"]
        zone = host.get("zone", "default")
        host_services = host.get("services", [])
        override = host_overrides.get(host_id, {})
        declared_cves = override.get("declared_cves", [])

        # Determiner l'image principale pour cet hote
        image = None
        dockerfile = None
        scan_mode = "skip"
        ports: list[str] = []
        all_declared_cves: list[str] = list(declared_cves)

        for svc in host_services:
            svc_name = svc["name"]
            svc_version = svc.get("version", "")
            svc_port = svc.get("port")
            info = resolve_image(svc_name, svc_version, imap)

            if svc_port:
                ports.append(str(svc_port))

            if info is None:
                continue

            mode = info.get("scan_mode", "skip")
            if mode == "declared":
                all_declared_cves.extend(info.get("declared_cves", []))
                continue
            if mode == "skip":
                continue

            # Trivy-scannable: prefer dockerfile over image
            if info.get("dockerfile") and not dockerfile:
                dockerfile = info["dockerfile"]
                scan_mode = "trivy"
            elif info.get("image") and not image:
                image = info["image"]
                scan_mode = "trivy"

        # Si pas d'image trivy mais des declared CVEs, utiliser le stub Windows
        if scan_mode == "skip" and all_declared_cves:
            dockerfile = "dockerfiles/windows-stub"
            scan_mode = "declared"

        if scan_mode == "skip" and not image and not dockerfile:
            # Aucune image connue, skip cet hote
            continue

        # Construire la definition du service
        svc_def: dict = {}
        if dockerfile:
            svc_def["build"] = {
                "context": ".",
                "dockerfile": f"{dockerfile}/Dockerfile",
            }
        elif image:
            svc_def["image"] = image

        svc_def["container_name"] = f"attck-{host_id}"
        svc_def["hostname"] = host_id

        if zone and zone != "internet":
            net_name = f"attck-{zone}"
            svc_def["networks"] = [net_name]
            networks_needed.add(net_name)

        # Labels OCI pour les CVEs declarees
        if all_declared_cves:
            labels: list[str] = []
            for cve in all_declared_cves:
                labels.append(f"org.opencontainers.vuln.{cve}=declared")
            svc_def["labels"] = labels

        svc_def["restart"] = "no"
        services_block[host_id] = svc_def

    # Generer le YAML
    compose: dict = {
        "version": "3.8",
        "services": services_block,
    }

    if networks_needed:
        compose["networks"] = {}
        for net in sorted(networks_needed):
            compose["networks"][net] = {"driver": "bridge"}

    return yaml.dump(compose, default_flow_style=False, sort_keys=False, allow_unicode=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Genere docker-compose.yml depuis la topologie")
    parser.add_argument("--topology", "-t", default=str(DEFAULT_TOPOLOGY),
                        help="Chemin vers le YAML de topologie")
    args = parser.parse_args()

    topology_path = Path(args.topology)
    if not topology_path.exists():
        print(f"Erreur : {topology_path} introuvable")
        sys.exit(1)

    content = generate_compose(topology_path)
    output_path = ROOT / "docker-compose.yml"
    output_path.write_text(content, encoding="utf-8")
    print(f"docker-compose.yml genere : {output_path}")


if __name__ == "__main__":
    main()
