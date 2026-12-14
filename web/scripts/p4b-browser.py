"""Only launched by the isolated Go integration test with a transient origin."""
import json
import re
import sys
from playwright.sync_api import sync_playwright

fixture = json.load(sys.stdin)
assert re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]+", fixture["url"])
with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="chrome")
    page = browser.new_page()
    page.set_default_timeout(15000)
    page.on("pageerror", lambda e: print("Page error:", e))
    page.on("response", lambda r: print(r.status, r.url.split("?")[0]) if r.status >= 400 else None)
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(fixture["url"] + "/") else route.abort())
    page.add_init_script("sessionStorage.setItem('fixture-run',JSON.stringify(%s));localStorage.setItem('artex_token',%s)" % (json.dumps(fixture["run"]), json.dumps(fixture["token"])))
    page.goto(fixture["url"] + "/p4b-check/")
    page.locator("section header button").first.click()
    for adapter in ("native", "ios", "unidbg"):
        button = page.locator('[data-check="%s"]' % adapter)
        button.wait_for()
        if adapter == "unidbg" and not button.is_enabled():
            print("unidbg unsupported")
            continue
        button.click()
        result = page.locator('[data-result="%s"]' % adapter)
        result.wait_for()
        print(adapter, result.inner_text())
    if fixture["avd"]:
        page.locator("#probe").click()
        page.locator("#device", has_text="fixture present").wait_for()
        print("Chromium -> ARTEX -> hostd -> emulator-5586: fixture present")
    for width in (390, 1280):
        page.set_viewport_size({"width":width, "height":780})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    browser.close()
