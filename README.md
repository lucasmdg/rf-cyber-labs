<div align="center">

<img src="proyectos/01_sdr_fm_waterfall/cover.jpg" alt="RF & Cyber Labs Banner" width="840">

# 📡🛡️ RF, SDR & Defensive Security Labs

**Laboratorio práctico continuo de Radiofrecuencia, Procesado Digital de Señal (DSP), Redes e Ingeniería de Detección (Blue Team) en Python.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Live Interactive Lab](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-22c55e?style=flat-square&logo=github)](https://lucasmdg.github.io/rf-cyber-labs/)
[![Focus](https://img.shields.io/badge/Focus-SDR%20%C2%B7%20DSP%20%C2%B7%20Blue%20Team-0A66C2?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-success?style=flat-square)](LICENSE)

> **Demo interactiva en el navegador:** [https://lucasmdg.github.io/rf-cyber-labs/](https://lucasmdg.github.io/rf-cyber-labs/) (simulador SDR Waterfall en tiempo real + monitor Blue Team con controles de ruido, filtros FIR, 802.11w PMF y DAI).

</div>

---

## Propósito

Este repositorio recoge laboratorios técnicos reproducibles donde paso conceptos de **telecomunicaciones, radiofrecuencia y seguridad defensiva** a código real y verificable. Cada práctica incluye implementación funcional, telemetría o simulación matemática, visualización de resultados y tests unitarios.

---

## Productos y Aplicaciones en Evolución (*Build in Public*)

| Producto | Versión actual | Demo Web en Vivo | Motor & Descripción |
|----------|----------------|------------------|---------------------|
| **[`ZeroTrustJWT`](apps/zerotrustjwt)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/zerotrustjwt/)** | Auditor local de vulnerabilidades en tokens JWT (RS256/HS256 Key Confusion, alg:none, kid injection) y políticas Zero-Trust — *Decodificador y auditor Zero-Upload de JWT + Detector de alg:none, Key Confusion, kid Path Traversal y tiempos exp/nbf*. |
| **[`TempestLab`](apps/tempestlab)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/tempestlab/)** | Simulador físico de emisiones electromagnéticas involuntarias en buses digitales y cálculo de blindaje Faraday — *Espectro de armónicos de onda trapezoidal (Fourier) + Calculadora de efectividad de blindaje (Schelkunoff) en dB*. |
| **[`HoneyPortStudio`](apps/honeyportstudio)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/honeyportstudio/)** | Laboratorio defensivo de servicios señuelo TCP, Canary Tokens locales y detección instantánea de movimiento lateral — *Diseñador de topología Deception por VLANs + Emulador de banners señuelo + Clasificador de escaneos internos*. |
| **[`TlsHandshakeViz`](apps/tlshandshakeviz)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/tlshandshakeviz/)** | Inspector byte a byte de TLS 1.3 Handshake, derivación HKDF, curvas elípticas X25519 y detección de Downgrade — *Simulador interactivo TLS 1.3 Key Schedule (HKDF) + Detector del canario DOWNGRD + Auditor de Cipher Suites*. |
| **[`SubGhzDecoder`](apps/subghzdecoder)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/subghzdecoder/)** | Analizador visual de tramas Sub-GHz, vulnerabilidad Replay en códigos fijos y criptografía Rolling Code — *Decodificador de trenes de pulsos OOK/Manchester + Comparador interactivo Código Fijo vs Rolling Code*. |
| **[`FiberBudget`](apps/fiberbudget)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/fiberbudget/)** | Simulador de enlaces de fibra óptica GPON (1310/1490/1550 nm) y traza reflectométrica OTDR en tiempo real — *Traza OTDR interactiva (Rayleigh + Fresnel) + Presupuesto óptico GPON Clase B+/C+ con splitters 1:32 y 1:64*. |
| **[`ProtoScope`](apps/protoscope)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/protoscope/)** | Disector visual de tramas binarias desconocidas, detector automático de campos CRC/longitud y fuzzer de robustez — *MVP Disector diferencial de capturas hexadecimales + Inferencia automática de campos fijos, contadores y CRC*. |
| **[`MeshSim`](apps/meshsim)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/meshsim/)** | Simulador visual interactivo de redes malladas de emergencia (estilo Meshtastic / LoRa) ante fallos e interferencias — *MVP Simulador de enrutamiento Managed Flooding + Caída de nodos en vivo + Cálculo Duty-Cycle EU868*. |
| **[`EchoRadar`](apps/echoradar)** | `v0.1` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/echoradar/)** | Laboratorio interactivo de radar acústico FMCW por chirps, correlación cruzada y efecto Doppler en navegador — *MVP Generador de chirps lineales FMCW (16–20 kHz) + Compresión de pulso + Pantalla Radar PPI*. |
| **[`ArtifactShield`](apps/artifactshield)** | `v0.2` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/artifactshield/)** | Inspector local de binarios, mapa de calor de entropía, Magic Bytes y auditoría criptográfica — *Extractor forense de IOCs/Strings + Detector de secciones UPX/Packed + Huellas SHA-256*. |
| **[`OrbitLink`](apps/orbitlink)** | `v0.3` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/orbitlink/)** | Planificador visual de enlaces LoRa/UHF, perfil de terreno con zonas de Fresnel y Doppler LEO — *Simulador de pases satelitales LEO (NOAA/ISS) + Curva Doppler SDR + Atenuación por lluvia*. |
| **[`PacketLens`](apps/packetlens)** | `v0.4` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/packetlens/)** | Analizador forense local (Zero-Upload) de capturas .pcap, DNS Tunneling y beaconing C2 — *Extractor automático de IOCs + Cadena de custodia SHA-256 + Detector de ARP/DHCP anómalo*. |
| **[`NetConfigGuard`](apps/netconfigguard)** | `v0.4` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/netconfigguard/)** | Auditor defensivo local de configuraciones de switches/routers (Cisco IOS) y generador automático de remediación — *Detector de Config Drift entre versiones + Scoring CIS Benchmark + Informe firmado SHA-256*. |
| **[`SignalCraft`](apps/signalcraft)** | `v0.4` | **[Abrir Workbench](https://lucasmdg.github.io/rf-cyber-labs/apps/signalcraft/)** | Estudio interactivo de módem por paquetes Audio/RF, telemetría digital y procesado de señal — *Tramas AX.25 / APRS reales (NRZI + Bit-Stuffing HDLC) + Decodificador de balizas GPS*. |

---

## Laboratorios publicados

| # | Laboratorio | Área | Qué implementa y valida |
|---|-------------|------|-------------------------|
| **01** | [`01_sdr_fm_waterfall`](proyectos/01_sdr_fm_waterfall) | **Radio / SDR & DSP** | Generación IQ en banda base (FM + ráfagas 2-FSK + AWGN), PSD de Welch, cascada espectral (*Waterfall*), DDC con filtros FIR y discriminador polar FM (`r = 0.9996`). |
| **02** | [`02_detector_anomalias_red_arp`](proyectos/02_detector_anomalias_red_arp) | **Blue Team / Redes & 802.11** | Detección defensiva de escaneos TCP por **Entropía de Shannon**, inundaciones inalámbricas `802.11 Deauthentication` (mitigación `802.11w PMF`) y conflictos MAC en Gateway (**ARP Spoofing** / DAI). |

---

## Ejecución rápida y Tests

```bash
pip install numpy scipy matplotlib

# Ejecutar laboratorios individuales
python proyectos/01_sdr_fm_waterfall/simulador_sdr_fm.py
python proyectos/02_detector_anomalias_red_arp/auditor_red_defensivo.py

# Ejecutar suite de tests unitarios
python -m unittest discover -s tests -v
```

---

## Marco ético

Todos los módulos de red y radiofrecuencia tienen un enfoque **estrictamente educativo y defensivo** (análisis de señal, detección de anomalías y endurecimiento de infraestructura en entornos de laboratorio aislado).

---

## Autor

**Lucas Méndez Díez** — [GitHub @lucasmdg](https://github.com/lucasmdg) · [LinkedIn](https://linkedin.com/in/lucasmdg)
