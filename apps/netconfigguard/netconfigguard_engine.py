"""
NetConfigGuard v0.1 — Auditor defensivo local de configuraciones de switches/routers (Cisco IOS) y generador automático de remediación
Entrega iterativa: MVP Parser de configuraciones Cisco IOS + 10 reglas de auditoría Capa 2/Management + Web App
Especificación: Construir parser estructurado de bloques running-config en Python y JS (interfaces, líneas VTY, VLANs, servicios globales) que detecte Telnet abierto, falta de service password-encryption, ausencia de DHCP Snooping, Dynamic ARP Inspection, Port-Security y BPDU Guard, con puntuación 0-100 y presets de laboratorio.
Autor: Lucas Méndez Díez (@lucasmdg)
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math

VERSION = "v0.1"
PRODUCT_ID = "netconfigguard"
RELEASE_TITLE = 'MVP Parser de configuraciones Cisco IOS + 10 reglas de auditoría Capa 2/Management + Web App'


def shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def crc16_ccitt(data: bytes, poly: int = 0x1021, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (((crc << 1) ^ poly) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc


def hamming74_encode_nibble(nibble: int) -> int:
    d1 = (nibble >> 3) & 1
    d2 = (nibble >> 2) & 1
    d3 = (nibble >> 1) & 1
    d4 = nibble & 1
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p3 = d2 ^ d3 ^ d4
    return (p1 << 6) | (p2 << 5) | (d1 << 4) | (p3 << 3) | (d2 << 2) | (d3 << 1) | d4


def hamming74_decode_byte(code7: int) -> tuple[int, bool]:
    b = [(code7 >> i) & 1 for i in range(6, -1, -1)]
    s1 = b[0] ^ b[2] ^ b[4] ^ b[6]
    s2 = b[1] ^ b[2] ^ b[5] ^ b[6]
    s3 = b[3] ^ b[4] ^ b[5] ^ b[6]
    syndrome = (s1 << 2) | (s2 << 1) | s3
    corrected = False
    if 1 <= syndrome <= 7:
        b[syndrome - 1] ^= 1
        corrected = True
    nibble = (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]
    return nibble, corrected


def audit_cisco_ios_config(config_text: str) -> dict:
    low = config_text.lower()
    checks = [
        ("service password-encryption", "service password-encryption" in low, "service password-encryption", "MEDIUM"),
        ("SSH v2 habilitado", "ip ssh version 2" in low, "ip ssh version 2", "HIGH"),
        ("Telnet deshabilitado en VTY", "transport input ssh" in low, "line vty 0 15\n transport input ssh", "CRITICAL"),
        ("DHCP Snooping global", "ip dhcp snooping" in low, "ip dhcp snooping", "HIGH"),
        ("Dynamic ARP Inspection (DAI)", "ip arp inspection" in low, "ip arp inspection vlan 10,20", "CRITICAL"),
        ("Spanning-Tree BPDU Guard", "spanning-tree portfast bpduguard" in low or "bpduguard enable" in low, "spanning-tree portfast bpduguard default", "HIGH"),
        ("Port-Security en acceso", "switchport port-security" in low, "switchport port-security\n switchport port-security violation restrict", "MEDIUM"),
        ("HTTP Server deshabilitado", "no ip http server" in low, "no ip http server", "MEDIUM"),
    ]
    findings = []
    remediations = []
    passed = 0
    for name, ok, fix, sev in checks:
        if ok:
            passed += 1
        else:
            findings.append({"control": name, "severity": sev, "remediation": fix})
            remediations.append(fix)
    score = round((passed / len(checks)) * 100)
    payload = {"version": VERSION, "score": score, "passed": passed, "total": len(checks), "findings": findings, "hardening_script": "\n!\n".join(remediations)}
    payload["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return payload


def analyze_network_flows(domains: list[str], intervals_sec: list[float]) -> dict:
    suspicious_dns = []
    for d in domains:
        sub = d.split(".")[0]
        ent = shannon_entropy_bytes(sub.encode("utf-8"))
        if len(sub) >= 18 and ent >= 3.5:
            suspicious_dns.append({"domain": d, "entropy": round(ent, 2), "length": len(sub)})
    beacon_detected = False
    cv = 1.0
    if len(intervals_sec) >= 4:
        mean_i = sum(intervals_sec) / len(intervals_sec)
        if mean_i > 0:
            var = sum((x - mean_i) ** 2 for x in intervals_sec) / len(intervals_sec)
            cv = math.sqrt(var) / mean_i
            beacon_detected = cv < 0.18
    report = {"version": VERSION, "suspicious_dns": suspicious_dns, "beacon_detected": beacon_detected, "jitter_cv": round(cv, 4)}
    report["sha256"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode("utf-8")).hexdigest()
    return report


def compute_rf_link_budget(freq_mhz: float, dist_km: float, tx_dbm: float = 14.0, tx_gain_dbi: float = 2.15, rx_gain_dbi: float = 2.15, obstacle_ratio: float = 0.0) -> dict:
    fspl_db = 32.44 + 20.0 * math.log10(max(0.05, dist_km)) + 20.0 * math.log10(max(1.0, freq_mhz))
    wavelength_m = 299.792458 / max(1.0, freq_mhz)
    fresnel_r1_m = 0.5 * math.sqrt(wavelength_m * dist_km * 1000.0)
    knife_edge_loss_db = 0.0
    if obstacle_ratio > 0.4:
        v = (obstacle_ratio - 0.4) * 2.4
        knife_edge_loss_db = max(0.0, 6.9 + 20.0 * math.log10(math.sqrt((v - 0.1) ** 2 + 1) + v - 0.1))
    rx_dbm = tx_dbm + tx_gain_dbi + rx_gain_dbi - fspl_db - knife_edge_loss_db
    lora_sf10_sens = -132.0
    margin_db = rx_dbm - lora_sf10_sens
    return {
        "version": VERSION,
        "fspl_db": round(fspl_db, 2),
        "fresnel_r1_m": round(fresnel_r1_m, 2),
        "diffraction_loss_db": round(knife_edge_loss_db, 2),
        "rx_power_dbm": round(rx_dbm, 2),
        "link_margin_db": round(margin_db, 2),
        "viable": margin_db >= 10.0,
    }


def inspect_binary_artifact(raw: bytes, declared_ext: str) -> dict:
    signatures = [
        (b"%PDF-", "pdf"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"PK\x03\x04", "zip"),
        (b"\x7fELF", "elf"),
        (b"MZ", "exe"),
    ]
    detected = "unknown"
    for magic, label in signatures:
        if raw.startswith(magic):
            detected = label
            break
    clean_ext = declared_ext.lower().lstrip(".")
    masquerading = detected != "unknown" and clean_ext != detected
    block_size = 64
    blocks = [
        round(shannon_entropy_bytes(raw[i : i + block_size]), 2)
        for i in range(0, len(raw), block_size)
    ] or [0.0]
    return {
        "version": VERSION,
        "detected_format": detected,
        "declared_ext": clean_ext,
        "masquerading_alert": masquerading,
        "global_entropy": round(shannon_entropy_bytes(raw), 3),
        "max_block_entropy": max(blocks),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def run_release_selfcheck() -> dict:
    if PRODUCT_ID == "netconfigguard":
        sample = "hostname SW-CORE\nservice password-encryption\nip ssh version 2\nline vty 0 4\n transport input telnet\n"
        return audit_cisco_ios_config(sample)
    if PRODUCT_ID == "packetlens":
        return analyze_network_flows(["a8f91c3d99e01b22f3a1c8.evil-c2.example", "api.github.com"], [30.1, 29.9, 30.0, 30.2, 29.8])
    if PRODUCT_ID == "orbitlink":
        return compute_rf_link_budget(868.0, 6.5, tx_dbm=14.0, obstacle_ratio=0.55)
    if PRODUCT_ID == "artifactshield":
        return inspect_binary_artifact(b"MZ" + bytes(range(250)), ".pdf")
    enc = hamming74_encode_nibble(0b1011) ^ 0b0000100
    dec, fixed = hamming74_decode_byte(enc)
    return {"version": VERSION, "decoded_nibble": dec, "fec_corrected": fixed, "crc16_demo": hex(crc16_ccitt(b"SIGNALCRAFT"))}


if __name__ == "__main__":
    print(json.dumps(run_release_selfcheck(), indent=2, ensure_ascii=False))
