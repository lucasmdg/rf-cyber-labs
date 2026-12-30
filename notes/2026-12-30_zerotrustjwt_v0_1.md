# Nota Técnica — ZeroTrustJWT `v0.1`: Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf

**Fecha:** 2026-12-30 · **Área:** Seguridad de Aplicaciones, Criptografía OAuth2/JWT & Zero-Trust Auth

## Fundamento físico / criptográfico / de protocolo

En el ataque de confusión de algoritmo RS256 -> HS256, si el backend confía en la cabecera 'alg' enviada por el cliente sin fijar el algoritmo esperado, reutiliza los bytes del certificado público RSA como secreto HMAC simétrico: cualquiera que descargue la clave pública de /jwks.json puede forjar firmas HMAC válidas.

## Qué se ha implementado en `v0.1`

1) Disección local sin red de Header/Payload/Signature Base64URL; 2) Motor de 9 reglas de seguridad criptográfica (alg pinning, entropía de secretos HMAC, ventana exp excesiva, ausencia de aud/iss, inyección en kid); 3) Comparador interactivo de validador vulnerable vs validador endurecido.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/zerotrustjwt/](https://lucasmdg.github.io/rf-cyber-labs/apps/zerotrustjwt/)
- **Código fuente:** [`apps/zerotrustjwt`](../apps/zerotrustjwt)
