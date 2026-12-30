# Changelog — ZeroTrustJWT

## v0.1 (2026-12-30) — Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf
- 1) Disección local sin red de Header/Payload/Signature Base64URL; 2) Motor de 9 reglas de seguridad criptográfica (alg pinning, entropía de secretos HMAC, ventana exp excesiva, ausencia de aud/iss, inyección en kid); 3) Comparador interactivo de validador vulnerable vs validador endurecido.
