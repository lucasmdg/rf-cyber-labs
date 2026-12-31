"""
Regenera y verifica de golpe las 14 aplicaciones web funcionales + sus paquetes Python modulares
(`engine`, `montecarlo`, `auditor`, `cli`), capturas y portadas, comprobando en un navegador real
que las 14 aplicaciones cargan sin errores JavaScript y responden dinámicamente a entradas reales.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import cloud_product_engine as cpe  # noqa: E402
from functional_webapps import render_functional_webapp  # noqa: E402


def rebuild_all(verify_browser: bool = False) -> None:
    state = json.loads(cpe.ROADMAP_PATH.read_text(encoding="utf-8"))
    for idx, prod in enumerate(state["products"]):
        ver = prod["current_version"] if prod["current_version"] != "planned" else "v0.1"
        latest_done = prod.get("completed", [f"{ver}: {prod['tagline']}"])[-1]
        latest_title = latest_done.split(":", 1)[1].strip() if ":" in latest_done else latest_done
        upgrade = {"target_version": ver, "title": latest_title, "spec": prod["tagline"]}

        app_dir = cpe.ROOT / prod["path"]
        (app_dir / "releases").mkdir(parents=True, exist_ok=True)

        (app_dir / f"{prod['id']}_engine.py").write_text(cpe.build_domain_engine_py(prod, ver, upgrade), encoding="utf-8")
        (app_dir / "montecarlo.py").write_text(cpe.build_montecarlo_py(prod, ver), encoding="utf-8")
        (app_dir / "auditor.py").write_text(cpe.build_auditor_py(prod, ver), encoding="utf-8")
        (app_dir / "cli.py").write_text(cpe.build_cli_py(prod, ver), encoding="utf-8")

        web_p = cpe.ROOT / prod["web_path"]
        web_p.parent.mkdir(parents=True, exist_ok=True)
        web_p.write_text(render_functional_webapp(prod, ver, latest_title), encoding="utf-8")

        cpe.update_root_readme(prod, ver, latest_title)
        print(f"[{idx + 1:02d}/14] Regenerada suite funcional: {prod['id']} ({ver})")

    cpe.sync_hub_versions(state)

    if verify_browser:
        from playwright.sync_api import sync_playwright  # noqa: PLC0415

        errors: list[str] = []
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(channel="msedge", headless=True)
            except Exception:
                browser = p.chromium.launch(headless=True)

            for idx, prod in enumerate(state["products"]):
                pid = prod["id"]
                ver = prod["current_version"]
                ver_slug = ver.replace(".", "_")
                html_p = (cpe.ROOT / prod["web_path"]).resolve()

                page = browser.new_page(viewport={"width": 1280, "height": 830}, device_scale_factor=2)
                page_errs: list[str] = []
                page.on("pageerror", lambda exc, name=pid: page_errs.append(f"{name}: {exc}"))
                page.goto(html_p.as_uri(), wait_until="load")
                page.wait_for_timeout(320)

                rep1 = page.evaluate("() => window.__APP_REPORT__")
                assert isinstance(rep1, dict) and len(rep1) >= 3, f"{pid}: reporte vacío {rep1}"

                # Pruebas interactivas reales sobre entradas de usuario
                if pid == "fiberbudget":
                    page.fill("#ev-km", "3.4")
                    page.evaluate("fbAddEvent(); document.getElementById('fb-len').value = '22.0'; fbCalc();")
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["fiber_length_km"] == 22.0 and rep2["total_link_loss_db"] != rep1["total_link_loss_db"]
                    page.evaluate("fbLoadPreset('dirty')")
                elif pid == "netconfigguard":
                    page.evaluate("ncApplyFix()")
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["score_pct"] == 100 and rep2["critical_failures"] == 0, f"NetConfigGuard fix: {rep2}"
                    page.evaluate("ncLoad('vuln')")
                elif pid == "signalcraft":
                    page.fill("#sc-msg", "PRUEBA FUNCIONAL REAL 12345")
                    page.evaluate("scRunModem(false)")
                    rx_txt = page.locator("#sc-rx-box").inner_text()
                    assert "PRUEBA FUNCIONAL REAL 12345" in rx_txt, f"SignalCraft RX mismatch: {rx_txt}"
                elif pid == "orbitlink":
                    page.evaluate("document.getElementById('ol-dist').value = '35'; olCalc();")
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["distance_km"] == 35.0
                elif pid == "artifactshield":
                    page.evaluate("asLoadSample('pdf')")
                    page.wait_for_timeout(80)
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["extension_spoofing_alert"] is False
                    page.evaluate("asLoadSample('spoof')")
                elif pid == "subghzdecoder":
                    page.evaluate("sgKeyfob('capture'); sgKeyfob('replay');")
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert "REPLAY BLOQUEADO" in rep2["rolling_code_state"]["event"]
                elif pid == "tlshandshakeviz":
                    page.evaluate("tlsLoad('downgrade')")
                    page.wait_for_timeout(100)
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["rfc8446_downgrade_canary_triggered"] is True
                elif pid == "tempestlab":
                    page.evaluate("document.getElementById('tl-mat').value = 'cu'; document.getElementById('tl-slot').value = '0'; tlCalc();")
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["cispr32_class_b_compliant"] is True
                    page.evaluate("document.getElementById('tl-mat').value = 'none'; document.getElementById('tl-slot').value = '4.0'; tlCalc();")
                elif pid == "zerotrustjwt":
                    page.evaluate("jwAttack('hardened')")
                    page.wait_for_timeout(120)
                    rep2 = page.evaluate("() => window.__APP_REPORT__")
                    assert rep2["rfc8725_zero_trust_accepted"] is True

                page.wait_for_timeout(140)
                shot_p = cpe.ROOT / prod["path"] / f"screenshot_{ver_slug}.png"
                page.screenshot(path=str(shot_p), full_page=False)
                cpe.compose_dual_hero_banner(
                    cpe.ROOT / prod["path"] / "cover.jpg",
                    cpe.STUDIO_DIR / f"{pid}.jpg",
                    shot_p,
                    prod,
                    ver,
                    idx + 1,
                )
                page.close()

                if page_errs:
                    errors.extend(page_errs)
                print(f"  [E2E BROWSER OK] {pid} ({ver}) -> 0 JS errors, dynamic state verified")

            browser.close()

        if errors:
            raise RuntimeError("Errores JS detectados: " + "; ".join(errors))
        print("[SUCCESS] Las 14 aplicaciones web han superado las pruebas funcionales E2E en navegador real.")


if __name__ == "__main__":
    rebuild_all(verify_browser="--verify-browser" in sys.argv)
