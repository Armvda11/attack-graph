# Architecture — attack-graph

## Vue d'ensemble

Le projet implémente un **raisonnement causal sur les vulnérabilités** : à partir d'une topologie réseau et d'une liste de CVEs, il dérive automatiquement tous les chemins d'attaque possibles depuis Internet jusqu'au Domain Controller, les score par risque, et simule l'impact d'un patchage.

Deux modes d'entrée co-existent :

```mermaid
flowchart LR
    subgraph static["Mode statique"]
        T1[network_topology.yaml]
        V1[vulnerabilities.json]
    end

    subgraph scan["Mode scan  ──scan"]
        T2[network_topology.yaml]
        D[Docker + Trivy]
        V2[vulnerabilities_scanned.json]
        T2 --> D --> V2
    end

    T1 & V1 --> R
    V2      --> R

    R[[Pipeline de raisonnement]]
    R --> OUT[output/]
```

---

## Pipeline de raisonnement (7 étapes)

```mermaid
flowchart TD
    IN1[topology + CVEs + MITRE ATT&CK] --> S1

    S1["① Chargement RDF\nloader.py"] --> S2
    S2["② Moteur de règles\nrule_engine.py\nforward-chaining → états & étapes"] --> S3
    S3["③ Raisonnement OWL\nowlrl\n+2 000 triples inférés"] --> S4
    S4["④ Sérialisation\noutput/attack_graph.ttl"] --> S5
    S5["⑤ Chemins + scoring\ngraph_builder.py + scorer.py\nDiGraph → tous les chemins → score CVSS"] --> S6
    S5 --> S7
    S6["⑥ Visualisation\noutput/index.html\nD3.js inline"]
    S7["⑦ Rapport texte\noutput/report.txt"]
```

---

## Pipeline scan Docker + Trivy

Déclenché par `--scan`, précède le pipeline de raisonnement.

```mermaid
flowchart TD
    TOPO[network_topology.yaml]
    IMAP[image_map.yaml]

    TOPO & IMAP --> CG["compose_gen.py\ngénère docker-compose.yml"]
    CG --> SR

    SR["scan_runner.py"]
    SR -->|"docker pull + trivy"| TJ1["scan_results/{host}_trivy.json"]
    SR -->|"docker build + trivy"| TJ2["scan_results/{host}_trivy.json"]
    SR -->|"docker build stub\n+ OCI LABELs"| LJ["scan_results/{host}_labels.json"]

    TJ1 & TJ2 & LJ --> SB

    SB["scan_bridge.py\n+ API NVD optionnelle"]
    SB --> VS[data/vulnerabilities_scanned.json]
    SB --> TS[data/network_topology_scanned.yaml]
```

### Stratégies de détection par hôte

| Hôte | Logiciel | Stratégie | CVEs cibles |
|---|---|---|---|
| web01 | Apache 2.4.49 | `trivy` (image hub) | CVE-2021-44228 (Log4j) |
| web01 | Log4j 2.14.1 | `trivy` (Dockerfile) | CVE-2022-22965 (Spring) |
| db01 | MySQL 8.0.26 | `trivy` (image hub) | — |
| db01 | OpenSSH 7.6 | `trivy` (Dockerfile) | — |
| app01 | Spring 5.3.13 | `trivy` (Dockerfile) | CVE-2022-22965 |
| mail01 | Exim 4.89 | `trivy` (Dockerfile) + LABEL | CVE-2019-10149 |
| dc01 | Samba/AD | `trivy` (Dockerfile) + LABEL | CVE-2020-1472 |
| ws01, fileserver01 | Windows | `declared` (OCI LABEL) | CVE-2020-0796, CVE-2021-34527 |

> Les CVEs Windows (PrintNightmare, SMBGhost, noPac) ne sont pas détectables par Trivy car elles n'ont pas de package Linux équivalent. Elles sont encodées comme `LABEL org.opencontainers.vuln.CVE-XXXX=...` dans les images stub Alpine.

---

## Moteur de règles (`rule_engine.py`)

Le moteur dérive les étapes d'attaque par **forward-chaining** à partir d'un état initial (`internet`, privilege=`none`).

### Modèle d'état

Un `AttackState` est un couple `(host_id, privilege)` :

| Privilege | Signification |
|---|---|
| `none` | Pas d'accès (état initial) |
| `user` | Accès utilisateur distant |
| `local_admin` | Admin local sur la machine |
| `domain_admin` | Contrôleur de domaine compromis (état final) |

### Règles appliquées

| Règle | Déclencheur | Effet |
|---|---|---|
| R1 — Initial Access | CVE exploitable depuis Internet (AV:N) | `none` → `user` sur un hôte DMZ |
| R2 — Remote Service | CVE exploitable depuis une zone accessible | `none` → `user` sur un hôte cible |
| R3 — PrivEsc | CVE locale sur l'hôte courant (AV:L) | `user` → `local_admin` |
| R5 — Lateral Movement | `local_admin` + CVE vers un hôte accessible | `local_admin` → `user`/`local_admin` sur l'hôte cible |
| R6 — Domain Escalation | CVE de type DC sur un DC accessible | `local_admin` → `domain_admin` |

Les règles consultent le graphe RDF pour vérifier la **joignabilité inter-zones** (règles pare-feu dans `network_topology.yaml`).

---

## Ontologie RDF (`ontology/`)

Deux ontologies OWL légères définissent les classes et propriétés utilisées dans le graphe de connaissances :

**`network.ttl`** — modèle réseau :
- `net:Host`, `net:Zone`, `net:FirewallRule`
- `net:hasZone`, `net:hasService`, `net:allows`

**`attack.ttl`** — modèle d'attaque :
- `attck:Vulnerability`, `attck:AttackStep`, `attck:AttackState`
- `attck:exploits`, `attck:leadsTo`, `attck:hasPrivilege`
- `attck:RemoteCodeExecution ⊂ attck:Vulnerability` (hiérarchie OWL)

Le raisonneur **OWL-RL** (`owlrl`) applique la clôture transitive et hérite les propriétés des sous-classes, ce qui génère ~2 000 triples supplémentaires.

---

## Scoring (`scorer.py`)

Le score d'un chemin est calculé comme le produit des probabilités d'exploitation de chaque étape :

$$\text{score}(P) = \prod_{e \in P} \text{exploit\_prob}(e.\text{cvss\_vector})$$

La probabilité d'exploitation est estimée depuis le vecteur CVSS v3 :

$$\text{exploit\_prob} = \frac{\text{CVSS Base Score}}{10} \times f(\text{AV}) \times f(\text{PR})$$

où $f(\text{AV})$ vaut 1.0 pour `NETWORK`, 0.6 pour `LOCAL`, etc.

### Chokepoints

Un chokepoint est une CVE dont la suppression réduit le plus de chemins. Calculé par simulation : pour chaque CVE candidate, on recompte les chemins survivants sans elle.

$$\text{reduction}(c) = 1 - \frac{|\{P \in \text{Paths} : c \notin P\}|}{|\text{Paths}|}$$

---

## Ajout d'un scénario réseau

1. Créer `data/scenarios/mon_reseau.yaml` en suivant le format de `network_topology.yaml`
2. Ajouter la clé `description:` en tête du fichier (affichée par `--list`)
3. Lancer avec `uv run main.py --scenario mon_reseau`

Structure minimale d'une topologie :

```yaml
description: "Mon réseau — description courte"

zones:
  - id: internet
    label: Internet
  - id: dmz
    label: DMZ

firewall_rules:
  - src: internet
    dst: dmz
    ports: [80, 443]

hosts:
  - id: web01
    zone: dmz
    os: linux
    services:
      - name: apache2
        version: "2.4.49"
        ports: [80, 443]
    cves: [CVE-2021-41773]   # mode statique uniquement
```

Pour le **mode scan**, ajouter l'entrée correspondante dans `data/image_map.yaml` :

```yaml
services:
  apache2:
    "2.4.49":
      image: "httpd:2.4.49"
      scan_mode: trivy
```

---

## Ajouter une image Docker pour le scan

Les images sont définies dans `dockerfiles/<nom>/Dockerfile`. Deux patterns :

**Pattern 1 — Image Docker Hub existante** (dans `image_map.yaml`) :
```yaml
services:
  mysql:
    "8.0.26":
      image: "mysql:8.0.26"
      scan_mode: trivy
```

**Pattern 2 — Dockerfile personnalisé** (pour des versions non disponibles sur le Hub) :
```yaml
services:
  log4j-app:
    "2.14.1":
      dockerfile: "dockerfiles/log4j-app"
      scan_mode: trivy
```

**Pattern 3 — CVEs déclarées via OCI LABEL** (pour des CVEs Windows non détectables par Trivy) :
```dockerfile
FROM alpine:3.15
LABEL org.opencontainers.vuln.CVE-2021-34527="PrintNightmare:Windows Print Spooler:declared"
```

Les LABELs sont lus par `scan_bridge.py` et injectés dans `vulnerabilities_scanned.json`.
