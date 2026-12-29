"""
Submódulo de entrega TlsHandshakeViz v0.1
Hito técnico: Simulador interactivo TLS 1.3 Key Schedule (HKDF) + Detector del canario DOWNGRD + Auditor de Cipher Suites
"""

RELEASE_META = {
    "product": 'tlshandshakeviz',
    "version": 'v0.1',
    "title": 'Simulador interactivo TLS 1.3 Key Schedule (HKDF) + Detector del canario DOWNGRD + Auditor de Cipher Suites',
    "spec": '1) Trazador visual del Key Schedule de TLS 1.3 (Early Secret -> Handshake Secret -> Master Secret con HKDF-Expand-Label); 2) Inspector hexadecimal de ClientHello/ServerHello que detecta el centinela anti-downgrade RFC 8446; 3) Evaluador de riesgo de replay en datos 0-RTT.',
}
