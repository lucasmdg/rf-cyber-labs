# Nota Técnica — TlsHandshakeViz `v0.1`: Simulador interactivo TLS 1.3 Key Schedule (HKDF) + Detector del canario DOWNGRD + Auditor de Cipher Suites

**Fecha:** 2026-12-29 · **Área:** Criptografía de Red, TLS 1.3 Internals, X25519 & Seguridad de Transporte

## Fundamento físico / criptográfico / de protocolo

En TLS 1.3 desaparece RSA estático para imponer Perfect Forward Secrecy con X25519/ECDHE en un solo viaje (1-RTT), y si un intermediario intenta forzar TLS 1.2, el servidor firma los últimos 8 bytes de su ServerHello.random con la cadena exacta 'DOWNGRD\x01' (44 4F 57 4E 47 52 44 01) para que el cliente aborte la conexión al instante.

## Qué se ha implementado en `v0.1`

1) Trazador visual del Key Schedule de TLS 1.3 (Early Secret -> Handshake Secret -> Master Secret con HKDF-Expand-Label); 2) Inspector hexadecimal de ClientHello/ServerHello que detecta el centinela anti-downgrade RFC 8446; 3) Evaluador de riesgo de replay en datos 0-RTT.

- **Simulador Web Zero-Upload:** [https://lucasmdg.github.io/rf-cyber-labs/apps/tlshandshakeviz/](https://lucasmdg.github.io/rf-cyber-labs/apps/tlshandshakeviz/)
- **Código fuente:** [`apps/tlshandshakeviz`](../apps/tlshandshakeviz)
