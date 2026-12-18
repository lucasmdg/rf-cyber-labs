# 02 — Ingeniería de Detección (Blue Team): Escaneo TCP por Entropía, 802.11 Deauth y ARP Spoofing

<p align="center">
  <img src="cover.jpg" alt="Blue Team Network Lab" width="800">
</p>

## Objetivo técnico

Implementar en Python tres heurísticas ligeras y explicables de **monitorización defensiva** sobre redes locales y enlaces inalámbricos:

1. **Detección de escaneo de puertos mediante Entropía de Shannon (`H(X)`)**:
   - En operación normal, el tráfico de un segmento de usuarios se concentra en pocos servicios (`443/TCP`, `53/UDP`, `22/TCP`), manteniendo una entropía baja (`~2.1–2.5 bits`).
   - Un barrido de puertos (`SYN scan`) dispersa la distribución uniforme de puertos destino y eleva `H(X) > 3.6 bits`.
2. **Monitorización de tramas de gestión `802.11 Deauthentication`**:
   - Detecta picos de tramas de desautenticación por segundo en el medio RF y documenta la mitigación estándar mediante **802.11w (Protected Management Frames / PMF)**.
3. **Verificación de integridad ARP del Gateway (Capa 2)**:
   - Alerta crítica cuando la IP de la puerta de enlace (`192.168.1.1`) aparece anunciada por múltiples direcciones MAC (*Man-in-the-Middle / ARP Poisoning*), mitigado en switches gestionables con **Dynamic ARP Inspection (DAI)** + **DHCP Snooping**.

## Arquitectura de detección

<p align="center">
  <img src="arquitectura_blue_team.png" alt="Arquitectura Blue Team" width="800">
</p>

## Panel de telemetría generado

<p align="center">
  <img src="reporte_deteccion_ciber.png" alt="Blue Team Detection Chart" width="800">
</p>

## Ejecución

```bash
python auditor_red_defensivo.py
```
