# ZeroTrustJWT (`v0.1`)

<p align="center"><img src="cover.jpg" width="860" alt="ZeroTrustJWT v0.1"></p>

**Simulador interactivo en directo:** [https://lucasmdg.github.io/rf-cyber-labs/apps/zerotrustjwt/](https://lucasmdg.github.io/rf-cyber-labs/apps/zerotrustjwt/)

## Fundamento Técnico
En el ataque de confusión de algoritmo RS256 -> HS256, si el backend confía en la cabecera 'alg' enviada por el cliente sin fijar el algoritmo esperado, reutiliza los bytes del certificado público RSA como secreto HMAC simétrico: cualquiera que descargue la clave pública de /jwks.json puede forjar firmas HMAC válidas.

## Novedades `v0.1` — Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf
1) Disección local sin red de Header/Payload/Signature Base64URL; 2) Motor de 9 reglas de seguridad criptográfica (alg pinning, entropía de secretos HMAC, ventana exp excesiva, ausencia de aud/iss, inyección en kid); 3) Comparador interactivo de validador vulnerable vs validador endurecido.

## Captura Real (`v0.1`)

<p align="center"><img src="screenshot_v0_1.png" width="820" alt="UI ZeroTrustJWT"></p>
