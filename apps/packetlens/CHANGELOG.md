# Changelog — PacketLens

## v0.1 (2026-12-18) — MVP Lector binario .pcap puro (Python + JS ArrayBuffer) y detector de anomalías TCP/DNS
- Implementar lector binario del formato clásico libpcap (.pcap) sin subir archivos a ningún servidor, extrayendo cabeceras Ethernet/IPv4/TCP/UDP/DNS y detectando escaneos SYN y subdominios de alta entropía sospechosos de exfiltración DNS.

## v0.2 (2026-12-21) — Detector estadístico de Beaconing C2 por jitter temporal y análisis FFT de intervalos
- Analizar series temporales entre conexiones salientes para cazar callbacks periódicos con jitter (beaconing) usando coeficiente de variación y periodicidad espectral, con gráfica interactiva de flujos.

## v0.3 (2026-12-24) — Motor de reglas Sigma-lite en navegador + Mapeo MITRE ATT&CK + Línea temporal forense
- 1) Evaluador en cliente de reglas declarativas de detección sobre flujos de red; 2) Etiquetado automático de técnicas MITRE ATT&CK (T1071, T1046, T1048); 3) Línea temporal interactiva filtrable por severidad.

## v0.4 (2026-12-31) — Extractor automático de IOCs + Cadena de custodia SHA-256 + Detector de ARP/DHCP anómalo
- 1) Extracción limpia y deduplicada de IPs, dominios y puertos sospechosos; 2) Detección de respuestas DHCP/ARP suplantadas; 3) Exportación de paquete forense verificable con hash SHA-256.
