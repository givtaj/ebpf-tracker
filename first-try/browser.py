# Drives the machine's own Chrome through its own chromedriver, with nothing installed.
#   python3 browser.py PICTURES ACTION...
# Actions: open=ADDRESS  scroll=HEADING  click=WORDS  see=WORDS  wait=SECONDS  text (print what a person sees)
# window=1 in the environment shows a real window; without it Chrome runs without one.
import base64, json, os, subprocess, sys, time, urllib.error, urllib.request

pictures, actions = sys.argv[1], sys.argv[2:]
os.makedirs(pictures, exist_ok=True)
driver = subprocess.Popen([os.path.join(os.environ["CHROMEWEBDRIVER"], "chromedriver"), "--port=9515", "--log-level=OFF"], stdout=subprocess.DEVNULL)

def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request("http://127.0.0.1:9515" + path, data, {"Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return json.load(answer)["value"]
    except urllib.error.HTTPError as error:
        raise RuntimeError(json.load(error)["value"]["message"].splitlines()[0]) from None

for _ in range(50):
    try:
        call("GET", "/status")
        break
    except OSError:
        time.sleep(0.2)
options = ["--window-size=1280,900", "--no-first-run"] + ([] if os.environ.get("window") else ["--headless=new"])
session = "/session/" + call("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {"args": options, "prefs": {"download.default_directory": os.path.expanduser("~/Downloads"), "download.prompt_for_download": False}}}}})["sessionId"]
seen = lambda: call("POST", session + "/execute/sync", {"script": "return document.body.innerText", "args": []})
failed = number = 0

def picture(name):
    global number
    number += 1
    with open(os.path.join(pictures, f"{number}-{name}.png"), "wb") as file:
        file.write(base64.b64decode(call("GET", session + "/screenshot")))

def find(words):
    quoted = json.dumps(words)
    path = f"//*[self::a or self::button or @role='button' or self::summary][contains(normalize-space(.), {quoted})]"
    for _ in range(75):
        found = [e for e in call("POST", session + "/elements", {"using": "xpath", "value": path}) if call("GET", session + "/element/" + list(e.values())[0] + "/displayed")]
        if found:
            return list(found[0].values())[0]
        time.sleep(0.2)

try:
    for action in actions:
        kind, _, words = action.partition("=")
        if kind == "open":
            call("POST", session + "/url", {"url": words})
            print("opened", words)
        elif kind == "wait":
            time.sleep(float(words))
        elif kind == "text":
            print("--- what a person sees\n" + "\n".join(line for line in seen().splitlines() if line.strip()) + "\n---")
        elif kind == "click":
            element, problem = find(words), "not on the page"
            for _ in range(5 if element else 0):
                call("POST", session + "/execute/sync", {"script": "arguments[0].scrollIntoView({block: 'center'})", "args": [{"element-6066-11e4-a52e-4f735466cecf": element}]})
                time.sleep(0.5)
                try:
                    call("POST", session + f"/element/{element}/click", {})
                    problem = None
                    break
                except RuntimeError as error:
                    problem = error
            failed += problem is not None
            time.sleep(1)
            print("clicked:" if problem is None else "NOT CLICKED:", words, problem or "-> " + call("GET", session + "/url"))
        elif kind == "scroll":
            call("POST", session + "/execute/sync", {"script": "for (const e of document.querySelectorAll('h1,h2,h3,summary,span')) if (e.textContent.trim().startsWith(arguments[0])) { e.scrollIntoView({block: 'center'}); return }", "args": [words]})
            time.sleep(3)
            print("scrolled to", words)
        elif kind == "see":
            there = any(words in seen() or time.sleep(0.2) for _ in range(50))
            failed += not there
            print("seen:" if there else "NOT SEEN:", words)
        if kind in ("open", "click"):
            time.sleep(1)
            picture("".join(c if c.isalnum() else "-" for c in words)[-40:])
finally:
    try:
        call("DELETE", session)
    finally:
        driver.terminate()
print("the page did what was asked" if not failed else f"{failed} of the actions did not work")
sys.exit(bool(failed))
