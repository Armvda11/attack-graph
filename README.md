# attack-graph

Générateur de graphes d'attaque causaux pour réseaux d'entreprise.

Le programme prend en entrée une topologie réseau et construit automatiquement tous les chemins qu'un attaquant pourrait emprunter depuis Internet jusqu'au Domain Controller, en enchaînant des CVEs réelles. Il calcule le score de risque de chaque chemin et simule l'effet de patcher chaque vulnérabilité.

Deux modes de fonctionnement :

- **Mode statique** — CVEs déclarées manuellement dans un fichier YAML
- **Mode scan** (`--scan`) — CVEs détectées automatiquement via Docker + Trivy, enrichies par l'API NVD

---

## Réseau simulé (CorpNet)

```mermaid
flowchart TD
    subgraph INT["INTERNET"]
        ATK(["Attaquant externe"])
    end

    subgraph DMZ["DMZ — 10.0.1.0/24"]
        WEB["web01\nApache 2.4.49 + Log4j 2.14.1\nPorts : 80, 443, 8080"]
        MAIL["mail01\nExim 4.89\nPorts : 25, 143"]
    end

    subgraph LANU["LAN Utilisateurs — 192.168.1.0/24"]
        WS1["ws01\nWindows 10\nPorts : 445, 3389"]
    end

    subgraph LANS["LAN Serveurs — 192.168.10.0/24"]
        DB["db01\nMySQL 8.0.26 + OpenSSH 7.6\nPorts : 3306, 22"]
        FS["fileserver01\nWindows Server 2016\nPorts : 445, 3389"]
        APP["app01\nSpring 5.3.13 + OpenSSH 7.6\nPorts : 8080, 22"]
    end

    subgraph DC["Contrôleur de Domaine — 192.168.20.0/24"]
        DC1[["dc01\nActive Directory / Samba\nWindows Server 2019"]]
    end

    ATK -->|"HTTP/HTTPS"| WEB
    ATK -->|"SMTP :25"| MAIL
    WEB -->|"MySQL :3306"| DB
    WEB -->|"HTTP :8080"| APP
    MAIL -->|"SSH :22"| APP
    WS1 -->|"SMB :445"| FS
    WS1 -->|"Kerberos :88"| DC1
    DB & FS & APP -->|"LDAP/Kerberos"| DC1

    classDef internet fill:#922b21,stroke:#e74c3c,color:#fff,font-weight:bold
    classDef dmz fill:#a04000,stroke:#e67e22,color:#fff
    classDef lanu fill:#154360,stroke:#3498db,color:#fff
    classDef lans fill:#512e5f,stroke:#9b59b6,color:#fff
    classDef dc fill:#0b5345,stroke:#1abc9c,color:#fff,stroke-width:3px,font-weight:bold

    class ATK internet
    class WEB,MAIL dmz
    class WS1 lanu
    class DB,FS,APP lans
    class DC1 dc
```

---

## Prérequis

| Outil | Version minimale | Rôle |
|---|---|---|
| Python | 3.11 | Interpréteur |
| [uv](https://docs.astral.sh/uv) | toute | Gestionnaire de paquets |
| Docker | 20+ | Mode `--scan` uniquement |

### Installer uv

```bash
# Linux / macOS
curl -LsSf https://astral.sh/uv/install.sh | sh

# Windows
powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
```

---

## Utilisation

### Mode statique (sans Docker)

Les CVEs sont lues depuis `data/vulnerabilities.json`.

```bash
# Scénario par défaut (CorpNet)
uv run main.py

# Lister les scénarios disponibles
uv run main.py --list

# Scénario hôpital
uv run main.py --scenario hospital

# Fichier de topologie personnalisé
uv run main.py --topology mon_reseau.yaml
```

### Mode scan (Docker + Trivy)

Les CVEs sont détectées automatiquement. Trivy tourne dans un conteneur Docker — aucune installation locale requise.

```bash
uv run main.py --scan
```

Le pipeline exécute automatiquement :

1. Génération du `docker-compose.yml` depuis la topologie
2. Build des images + scan Trivy (via `aquasec/trivy`)
3. Fusion des résultats + enrichissement NVD → `vulnerabilities_scanned.json`
4. Pipeline de raisonnement complet

Pour enrichir les CVEs avec les scores CVSS officiels (optionnel, accélère les requêtes NVD) :

```bash
export NVD_API_KEY=votre_cle
uv run main.py --scan
```

---

## Résultats

Après exécution, les fichiers suivants sont générés dans `output/` :

| Fichier | Contenu |
|---|---|
| `index.html` | Visualisation interactive (graphe D3.js) |
| `report.txt` | Rapport texte : chemins, noeuds critiques, recommandations |
| `graph_data.json` | Données JSON pour la visualisation |
| `attack_graph.ttl` | Graphe complet en RDF/Turtle (~5 000 triples) |

---

## Visualisation

Ouvrir `output/index.html` dans un navigateur :

```bash
# Linux
xdg-open output/index.html

# macOS
open output/index.html
```

L'interface propose :

- **Onglet Chemins** — liste des chemins d'attaque classés par risque, avec mise en évidence interactive sur le graphe
- **Onglet Patchage** — simulation : cliquer sur une CVE montre combien de chemins disparaissent si elle est corrigée

---

## Dépendances Python

| Paquet | Rôle |
|---|---|
| `rdflib` | Base de connaissances RDF et requêtes SPARQL |
| `owlrl` | Raisonnement OWL-RL (transitivité, hiérarchie) |
| `networkx` | Calcul des chemins et noeuds critiques (DiGraph) |
| `pyyaml` | Lecture des topologies réseau |
| `requests` | Enrichissement via API NVD v2 (mode scan) |

---

## Documentation complémentaire

- [Architecture et pipeline](docs/ARCHITECTURE.md) — conception du système, flux de données, choix techniques
