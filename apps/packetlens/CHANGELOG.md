# Changelog — PacketLens

## v0.1 (2026-12-18) — MVP Lector binario .pcap puro (Python + JS ArrayBuffer) y detector de anomalías TCP/DNS
- Implementar lector binario del formato clásico libpcap (.pcap) sin subir archivos a ningún servidor, extrayendo cabeceras Ethernet/IPv4/TCP/UDP/DNS y detectando escaneos SYN y subdominios de alta entropía sospechosos de exfiltración DNS.

## v0.2 (2026-12-21) — Detector estadístico de Beaconing C2 por jitter temporal y análisis FFT de intervalos
- Analizar series temporales entre conexiones salientes para cazar callbacks periódicos con jitter (beaconing) usando coeficiente de variación y periodicidad espectral, con gráfica interactiva de flujos.
