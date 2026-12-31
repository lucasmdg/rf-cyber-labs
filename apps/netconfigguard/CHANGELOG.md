# Changelog — NetConfigGuard

## v0.1 (2026-12-18) — MVP Parser de configuraciones Cisco IOS + 10 reglas de auditoría Capa 2/Management + Web App
- Construir parser estructurado de bloques running-config en Python y JS (interfaces, líneas VTY, VLANs, servicios globales) que detecte Telnet abierto, falta de service password-encryption, ausencia de DHCP Snooping, Dynamic ARP Inspection, Port-Security y BPDU Guard, con puntuación 0-100 y presets de laboratorio.

## v0.2 (2026-12-20) — Generador automático de script de Hardening + Diff interactivo Antes/Después
- Generar automáticamente los comandos exactos de remediación IOS para cada hallazgo con vista diff lado a lado en la Web App, explicación del riesgo (MITM, STP Root Hijack, CAM Flood) y exportación del plan de cambio.

## v0.3 (2026-12-23) — Analizador semántico de ACLs sombreadas + Mapa visual de VLANs + Detector de Trunks abiertos
- 1) Detectar reglas ACL inalcanzables (shadowed) y permisos any-any peligrosos; 2) Auditar trunks sin poda de VLAN nativa (VLAN hopping); 3) Dibujar en Canvas la topología de VLANs expuestas.

## v0.4 (2026-12-31) — Detector de Config Drift entre versiones + Scoring CIS Benchmark + Informe firmado SHA-256
- 1) Comparador diferencial entre dos snapshots running-config para cazar cambios no autorizados; 2) Desglose de puntuación por plano de control, gestión y datos; 3) Exportación JSON firmada con SHA-256.
