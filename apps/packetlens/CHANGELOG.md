# Changelog — PacketLens

## v0.1 (2026-12-18) — MVP Lector binario .pcap puro (Python + JS ArrayBuffer) y detector de anomalías TCP/DNS
- Implementar lector binario del formato clásico libpcap (.pcap) sin subir archivos a ningún servidor, extrayendo cabeceras Ethernet/IPv4/TCP/UDP/DNS y detectando escaneos SYN y subdominios de alta entropía sospechosos de exfiltración DNS.
