"""Browser smoke test of actual local API, real exports and PDF rendering."""
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/"security-reports"/"browser"
OUTPUT.mkdir(parents=True,exist_ok=True)
BASE="http://127.0.0.1:5000"
SOURCE="from flask import request\nvalue = request.args.get('q')\nquery = 'SELECT '+value\ncursor.execute(query)\n"

def main():
    proc=subprocess.Popen([sys.executable,"app.py"],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                with urlopen(BASE+"/api/health",timeout=1) as resp:
                    if resp.status==200: break
            except OSError:
                time.sleep(.25)
        else: raise RuntimeError("Loopback service did not start")
        with sync_playwright() as pw:
            browser=pw.chromium.launch(headless=True)
            page=browser.new_page(viewport={"width":1440,"height":1000},accept_downloads=True)
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(BASE)
            page.wait_for_function("document.getElementById('engineStatus').textContent.includes('ready')")
            page.locator("#pasteName").fill("training_review.py")
            page.locator("#pasteSource").fill(SOURCE)
            page.locator("#addPaste").click()
            page.locator("#run").click()
            page.wait_for_selector("#findings",state="visible")
            page.locator("#findingList details").first.locator("summary").click()
            assert page.locator(".trace-list").first.is_visible()
            page.screenshot(path=str(OUTPUT/"findings-desktop.png"),full_page=True,animations="disabled")
            for button,ext in (("json","json"),("csv","csv"),("sarif","sarif")):
                with page.expect_download() as dl:
                    page.locator("#"+button).click()
                dl.value.save_as(str(OUTPUT/("actual-training-review."+ext)))
            data=json.loads((OUTPUT/"actual-training-review.json").read_text())
            assert data["summary"]["coverage_complete"]
            assert any(x["method"]=="data-flow" and x["cwe_id"]=="CWE-89" for x in data["issues"])
            sarif=json.loads((OUTPUT/"actual-training-review.sarif").read_text())
            assert any(x.get("codeFlows") for x in sarif["runs"][0]["results"])
            assert "propagation" in (OUTPUT/"actual-training-review.csv").read_text()
            page.emulate_media(media="print")
            for theme in ("dark","light"):
                page.locator("html").evaluate("(el,t)=>el.dataset.theme=t",theme)
                assert page.locator(".report-body").evaluate("(el)=>getComputedStyle(el).backgroundColor")=="rgb(255, 255, 255)"
                assert page.locator(".report-body h2").evaluate("(el)=>getComputedStyle(el).color")=="rgb(19, 36, 55)"
            page.locator("html").evaluate("(el)=>el.dataset.theme='dark'")
            page.pdf(path=str(OUTPUT/"actual-training-review.pdf"),format="A4",print_background=True,prefer_css_page_size=True)
            page.emulate_media(media="screen")
            assert (OUTPUT/"actual-training-review.pdf").read_bytes().startswith(b"%PDF")
            page.locator("#theme").click()
            assert page.locator("html").get_attribute("data-theme")=="light"
            page.set_viewport_size({"width":390,"height":844})
            page.screenshot(path=str(OUTPUT/"findings-mobile.png"),full_page=True,animations="disabled")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            assert not errors,errors
            browser.close()
        (OUTPUT/"validation.json").write_text(json.dumps({"status":"passed","scope":"Chromium desktop/mobile smoke test on an intentionally unsafe synthetic source file","checks":["real API scan","data-flow trace rendered","JSON, CSV and SARIF download","SARIF trace parity","PDF rendered","print palette verified in dark and light themes","theme toggle","mobile overflow","no page errors"]},indent=2))
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill()
if __name__=="__main__": main()
