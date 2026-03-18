package dockerfile.security

import future.keywords.contains
import future.keywords.if

# ─────────────────────────────────────────────
# RÈGLE 1 — L'image de base doit être pinnée par digest SHA
# Raison : sans digest, "python:3.11" peut changer silencieusement
#          et introduire une image compromise (supply chain attack)
# ─────────────────────────────────────────────
deny contains msg if {
    input[i].Cmd == "from"
    val := input[i].Value[0]
    not contains(val, "@sha256:")
    msg := sprintf("FAIL [supply-chain] Image de base '%v' non pinnée par digest SHA256. Utilisez 'image@sha256:...'", [val])
}

# ─────────────────────────────────────────────
# RÈGLE 2 — Un utilisateur non-root doit être défini
# Raison : tourner en root dans un container = escalade de privilèges
#          triviale si l'app est compromise
# ─────────────────────────────────────────────
deny contains msg if {
    not has_user_instruction
    msg := "FAIL [least-privilege] Aucune directive USER trouvée. Le container tourne en root."
}

has_user_instruction if {
    input[i].Cmd == "user"
}

# ─────────────────────────────────────────────
# RÈGLE 3 — Le port 22 (SSH) ne doit pas être exposé
# Raison : SSH dans un container est une mauvaise pratique,
#          vecteur d'attaque latérale
# ─────────────────────────────────────────────
deny contains msg if {
    input[i].Cmd == "expose"
    port := input[i].Value[_]
    port == "22"
    msg := "FAIL [attack-surface] Port 22 (SSH) exposé. Supprimer la directive EXPOSE 22."
}

# ─────────────────────────────────────────────
# RÈGLE 4 — WORKDIR doit être défini explicitement
# Raison : sans WORKDIR, les fichiers atterrissent dans /
#          et les chemins relatifs sont ambigus
# ─────────────────────────────────────────────
deny contains msg if {
    not has_workdir
    msg := "FAIL [best-practice] Aucune directive WORKDIR. Définir un répertoire de travail explicite."
}

has_workdir if {
    input[i].Cmd == "workdir"
}

# ─────────────────────────────────────────────
# RÈGLE 5 — pip install doit utiliser --no-cache-dir
# Raison : le cache pip gonfle l'image et peut contenir
#          des artefacts sensibles
# ─────────────────────────────────────────────
deny contains msg if {
    input[i].Cmd == "run"
    val := input[i].Value[_]
    contains(val, "pip install")
    not contains(val, "--no-cache-dir")
    msg := "FAIL [image-hygiene] pip install sans --no-cache-dir. Ajouter le flag pour réduire la taille de l'image."
}

# ─────────────────────────────────────────────
# RÈGLE 6 — COPY . . est autorisé seulement si un .dockerignore existe
# (cette règle est un warn, pas un deny — à titre pédagogique)
# ─────────────────────────────────────────────
warn contains msg if {
    input[i].Cmd == "copy"
    input[i].Value[0] == "."
    msg := "WARN [data-exposure] COPY . . détecté. S'assurer qu'un .dockerignore est présent pour exclure .env, .git, etc."
}
