package kubernetes.security

import future.keywords.contains
import future.keywords.if

# ─────────────────────────────────────────────
# RÈGLE 1 — Les containers ne doivent pas tourner en root
# ─────────────────────────────────────────────
deny contains msg if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.securityContext.runAsNonRoot == true
    msg := sprintf("FAIL [least-privilege] Container '%v' : runAsNonRoot non défini à true.", [container.name])
}

# ─────────────────────────────────────────────
# RÈGLE 2 — Le système de fichiers doit être en lecture seule
# ─────────────────────────────────────────────
deny contains msg if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.securityContext.readOnlyRootFilesystem == true
    msg := sprintf("FAIL [containment] Container '%v' : readOnlyRootFilesystem non défini à true.", [container.name])
}

# ─────────────────────────────────────────────
# RÈGLE 3 — Pas de privileged: true
# ─────────────────────────────────────────────
deny contains msg if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("FAIL [privilege-escalation] Container '%v' tourne en mode privileged.", [container.name])
}

# ─────────────────────────────────────────────
# RÈGLE 4 — Les ressources CPU/mémoire doivent être limitées
# ─────────────────────────────────────────────
deny contains msg if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.limits
    msg := sprintf("FAIL [resource-abuse] Container '%v' : aucune limite de ressources définie (CPU/mémoire).", [container.name])
}

# ─────────────────────────────────────────────
# RÈGLE 5 — Les images doivent être pinnées (pas de :latest)
# ─────────────────────────────────────────────
deny contains msg if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    endswith(container.image, ":latest")
    msg := sprintf("FAIL [supply-chain] Container '%v' utilise le tag ':latest'. Utiliser un tag ou digest précis.", [container.image])
}
