"""
Submódulo de entrega ZeroTrustJWT v0.1
Hito técnico: Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf
"""

RELEASE_META = {
    "product": 'zerotrustjwt',
    "version": 'v0.1',
    "title": 'Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf',
    "spec": '1) Disección local sin red de Header/Payload/Signature Base64URL; 2) Motor de 9 reglas de seguridad criptográfica (alg pinning, entropía de secretos HMAC, ventana exp excesiva, ausencia de aud/iss, inyección en kid); 3) Comparador interactivo de validador vulnerable vs validador endurecido.',
}
