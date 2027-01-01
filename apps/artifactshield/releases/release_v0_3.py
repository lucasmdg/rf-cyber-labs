"""Registro inmutable del hito evolutivo ArtifactShield v0.3."""

RELEASE_META = {
    "product": 'artifactshield',
    "version": 'v0.3',
    "title": 'Escáner local de secretos filtrados + Auditor de JWT/KDF débiles + Guía de remediación',
    "spec": '1) Detección combinada por entropía de Shannon y patrones de tokens API/claves privadas; 2) Análisis de cabeceras JWT inseguras (alg:none, HS256 débil) y parámetros PBKDF2/Argon2id; 3) Recomendaciones concretas de código seguro.',
}
