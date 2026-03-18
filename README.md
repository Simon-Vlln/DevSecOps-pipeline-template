# DevSecOps Pipeline Template

> Pipeline CI/CD orienté sécurité, réutilisable sur n'importe quel projet.
> Chaque commit passe par 4 gates de sécurité avant d'atteindre la production.

[![SAST](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/sast.yml/badge.svg)](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/sast.yml)
[![SCA](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/sca.yml/badge.svg)](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/sca.yml)
[![Policy](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/policy-sbom.yml/badge.svg)](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/policy-sbom.yml)
[![DAST](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/dast.yml/badge.svg)](https://github.com/Simon-Vlln/devsecops-pipeline-template/actions/workflows/dast.yml)

---

## Architecture du pipeline

```
[git push / pull request]
        │
        ▼
┌─────────────────────────────────────────────────────────────┐
│  GATE 1 — Code Security                                     │
│                                                             │
│  ┌──────────────────┐    ┌──────────────────────────────┐   │
│  │  GitLeaks        │    │  Semgrep                     │   │
│  │  Secrets en dur  │    │  SAST : injections, OWASP    │   │
│  │  dans le code    │    │  Top 10, patterns dangereux  │   │
│  └──────────────────┘    └──────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
        │ (si Gate 1 OK)
        ▼
┌─────────────────────────────────────────────────────────────┐
│  GATE 2 — Dependencies & Container Security                 │
│                                                             │
│  ┌──────────────────┐    ┌──────────────────────────────┐   │
│  │  Trivy (fs)      │    │  Trivy (image)               │   │
│  │  CVE dans les    │    │  CVE dans les layers         │   │
│  │  dépendances     │    │  Docker                      │   │
│  └──────────────────┘    └──────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
        │ (si Gate 2 OK)
        ▼
┌─────────────────────────────────────────────────────────────┐
│  GATE 3 — Policy as Code (OPA/Conftest)                     │
│                                                             │
│  ┌──────────────────┐    ┌──────────────────────────────┐   │
│  │  Dockerfile      │    │  Kubernetes manifests        │   │
│  │  · no root user  │    │  · no privileged containers  │   │
│  │  · no SSH port   │    │  · resource limits required  │   │
│  │  · pinned image  │    │  · no :latest tags           │   │
│  └──────────────────┘    └──────────────────────────────┘   │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Syft — génération SBOM (Software Bill of Materials) │   │
│  │  Liste exhaustive des composants de l'image          │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
        │ (si Gate 3 OK + push sur main)
        ▼
┌─────────────────────────────────────────────────────────────┐
│  GATE 4 — Dynamic Testing + Supply Chain                    │
│                                                             │
│  ┌──────────────────┐    ┌──────────────────────────────┐   │
│  │  OWASP ZAP       │    │  Cosign                      │   │
│  │  DAST : scan     │    │  Signature cryptographique   │   │
│  │  de l'app live   │    │  de l'image (keyless)        │   │
│  └──────────────────┘    └──────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
        │ (si toutes les gates OK)
        ▼
     DEPLOY
```

---

## Outils utilisés

| Outil | Rôle | Gate |
|-------|------|------|
| **GitLeaks** | Détection de secrets dans l'historique git | 1 |
| **Semgrep** | Analyse statique (SAST) : injections SQL, XSS, OWASP Top 10 | 1 |
| **Trivy** | Scan CVE des dépendances et des images Docker (SCA) | 2 |
| **OPA/Conftest** | Policy-as-Code : Dockerfile et manifests Kubernetes | 3 |
| **Syft** | Génération du SBOM au format SPDX | 3 |
| **OWASP ZAP** | Analyse dynamique (DAST) de l'app en fonctionnement | 4 |
| **Cosign** | Signature cryptographique de l'image (supply chain) | 4 |

---

## Les vulnérabilités intentionnelles de la sample-app

La `sample-app` contient volontairement des failles pour démontrer les capacités de détection du pipeline :

| # | Faille | Détectée par | Fichier |
|---|--------|--------------|---------|
| 1 | Secret en dur (`SECRET_KEY = "super_secret_..."`) | GitLeaks | `app.py` |
| 2 | Injection SQL (concaténation dans requête) | Semgrep | `app.py` |
| 3 | Path traversal (`/file?name=../../etc/passwd`) | Semgrep | `app.py` |
| 4 | `debug=True` en production | Semgrep | `app.py` |
| 5 | Dépendances avec CVE connues (Flask 2.0.1, etc.) | Trivy | `requirements.txt` |
| 6 | Image Docker non-pinnée (pas de digest SHA) | OPA | `Dockerfile` |
| 7 | Container tourne en root (pas de `USER`) | OPA | `Dockerfile` |
| 8 | Port SSH (22) exposé | OPA | `Dockerfile` |

---

## Structure du repo

```
.
├── .github/workflows/
│   ├── sast.yml            # Gate 1 : Semgrep
│   ├── sca.yml             # Gate 1+2 : GitLeaks + Trivy
│   ├── policy-sbom.yml     # Gate 3 : OPA + Syft + Cosign
│   ├── dast.yml            # Gate 4 : OWASP ZAP
│   └── full-pipeline.yml   # Orchestration complète
├── policies/opa/
│   ├── dockerfile.rego     # Règles OPA pour les Dockerfiles
│   └── kubernetes.rego     # Règles OPA pour les manifests K8s
├── sample-app/
│   ├── app.py              # API Flask (avec failles intentionnelles)
│   ├── requirements.txt    # Dépendances (volontairement obsolètes)
│   ├── Dockerfile          # (avec mauvaises pratiques intentionnelles)
│   └── .zap/rules.tsv      # Configuration OWASP ZAP
└── docs/
    └── pipeline-architecture.md
```

---

## Comment utiliser ce template sur ton projet

1. Copier le dossier `.github/workflows/` dans ton repo
2. Copier le dossier `policies/opa/` dans ton repo
3. Adapter les chemins dans les workflows (remplacer `./sample-app` par `.`)
4. Ajouter le secret `SEMGREP_APP_TOKEN` dans les Settings GitHub du repo
5. Pousser — le pipeline se déclenche automatiquement

---
