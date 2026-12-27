"""Plain-language help for each kind of problem: why it matters and what the fix looks like. Keyed by CWE number."""
from __future__ import annotations

import re

from .models import Finding

GUIDE: dict[int, dict[str, str]] = {
    22: {"title": "File path chosen by the caller",
         "why": "A value like ../../.env walks out of the folder you meant to serve, so a caller can read or overwrite "
                "other files the app can reach.",
         "fix": "Resolve the final path, then check it is still inside the folder before you use it.",
         "bad": "path = FOLDER / name\nreturn FileResponse(path)",
         "good": "root = FOLDER.resolve()\npath = (root / name).resolve()\nif not path.is_relative_to(root):\n"
                 "    raise HTTPException(404)\nreturn FileResponse(path)"},
    78: {"title": "Shell command built from input",
         "why": "The shell reads characters such as ; and | as new commands, so input can run programs of its own.",
         "fix": "Pass a list of arguments and leave the shell out.",
         "bad": "subprocess.run(f\"convert {name} out.png\", shell=True)",
         "good": "subprocess.run([\"convert\", \"--\", name, \"out.png\"], check=True)"},
    79: {"title": "Input sent back as HTML",
         "why": "If the text holds a script tag, it runs in the browser of whoever opens the page, with their login.",
         "fix": "Render through a template that escapes, or escape the value yourself.",
         "bad": "return f\"<b>{name}</b>\"", "good": "return render_template(\"hello.html\", name=name)"},
    89: {"title": "SQL built from input",
         "why": "Input can close the string and add its own SQL, which can read or change any row the app can.",
         "fix": "Keep the query text fixed and pass values as bound parameters.",
         "bad": "db.execute(f\"select * from users where name = '{name}'\")",
         "good": "db.execute(\"select * from users where name = ?\", (name,))"},
    90: {"title": "LDAP query built from input", "why": "Characters such as * and ) change what the filter matches.",
         "fix": "Escape the value with the library's filter helper.",
         "bad": "conn.search(base, f\"(uid={name})\")",
         "good": "conn.search(base, f\"(uid={escape_filter_chars(name)})\")"},
    94: {"title": "Input run as code", "why": "Whoever controls the text controls the program.",
         "fix": "Parse data with a parser that can't run anything, or pick from a fixed set of actions.",
         "bad": "value = eval(text)", "good": "value = ast.literal_eval(text)"},
    250: {"title": "More permission than needed", "why": "A bug in the program gets the same rights the program has.",
          "fix": "Run as an ordinary user and grant only what is used.", "bad": "", "good": ""},
    295: {"title": "TLS certificate check turned off",
          "why": "Anyone on the network path can pretend to be the server and read or change the traffic.",
          "fix": "Leave verification on. For a private certificate authority, point to its file.",
          "bad": "requests.get(url, verify=False)", "good": "requests.get(url, verify=\"/etc/ssl/company-ca.pem\")"},
    306: {"title": "Route without a login check", "why": "Anyone who can reach the server can call it.",
          "fix": "Add the same login dependency the other routes use, or note that it is meant to be public.",
          "bad": "@app.delete(\"/items/{id}\")\ndef delete(id: int): ...",
          "good": "@app.delete(\"/items/{id}\")\ndef delete(id: int, user=Depends(current_user)): ..."},
    327: {"title": "Weak hash or cipher", "why": "MD5 and SHA-1 can be forged. That matters for signatures and passwords, "
          "not for cache keys.",
          "fix": "Use SHA-256 for integrity and a password hash such as argon2 for passwords.",
          "bad": "hashlib.md5(data)", "good": "hashlib.sha256(data)"},
    330: {"title": "Secret made with a predictable generator",
          "why": "The random module can be predicted after seeing enough of its output, so a token can be guessed.",
          "fix": "Use the secrets module for anything that grants access.",
          "bad": "token = str(random.random())", "good": "token = secrets.token_urlsafe(32)"},
    347: {"title": "Token signature not checked", "why": "Anyone can write their own token and choose who they are.",
          "fix": "Verify the signature and name the algorithm you accept.",
          "bad": "jwt.decode(token, options={\"verify_signature\": False})",
          "good": "jwt.decode(token, KEY, algorithms=[\"HS256\"])"},
    352: {"title": "Login flow can be started by someone else",
          "why": "Without a one-time state value, an attacker can make a victim finish a login the attacker began.",
          "fix": "Store a random state before redirecting and compare it in the callback.",
          "bad": "return RedirectResponse(auth_url)",
          "good": "state = secrets.token_urlsafe()\nrequest.session[\"state\"] = state\n"
                  "return RedirectResponse(f\"{auth_url}&state={state}\")"},
    489: {"title": "Debug mode on", "why": "Debug pages show source code and settings, and some let a visitor run code.",
          "fix": "Read the setting from the environment and default to off.", "bad": "app.run(debug=True)",
          "good": "app.run(debug=os.getenv(\"DEBUG\") == \"1\")"},
    501: {"title": "Input stored as trusted data", "why": "Later code may treat a session value as already checked.",
          "fix": "Check the value first and use fixed key names.", "bad": "session[name] = value",
          "good": "if value in THEMES:\n    session[\"theme\"] = value"},
    502: {"title": "Loading a format that can run code",
          "why": "pickle and full YAML can call functions while loading, so a crafted file runs commands.",
          "fix": "Use JSON, or yaml.safe_load.", "bad": "data = pickle.loads(body)", "good": "data = json.loads(body)"},
    532: {"title": "Secret written to a log", "why": "Logs are copied and kept, and more people can read them.",
          "fix": "Log that it happened, not the value.", "bad": "log.info(\"token %s\", token)",
          "good": "log.info(\"token issued for user %s\", user.id)"},
    601: {"title": "Redirect chosen by the caller", "why": "A link to your site can send people to a fake login page.",
          "fix": "Accept only paths on your own site, or names from a fixed list.",
          "bad": "return redirect(request.args[\"next\"])",
          "good": "target = request.args.get(\"next\", \"/\")\nif target not in PAGES:\n    target = \"/\"\n"
                  "return redirect(target)"},
    611: {"title": "XML parser reads external files",
          "why": "An XML document can name a file on the server and get it back.",
          "fix": "Turn external entities off or use defusedxml.", "bad": "etree.XMLParser(resolve_entities=True)",
          "good": "defusedxml.ElementTree.fromstring(body)"},
    614: {"title": "Cookie sent without encryption", "why": "On plain HTTP, anyone on the network can copy the login.",
          "fix": "Set secure, httponly and samesite.", "bad": "resp.set_cookie(\"sid\", sid)",
          "good": "resp.set_cookie(\"sid\", sid, secure=True, httponly=True, samesite=\"lax\")"},
    636: {"title": "Error treated as success", "why": "If the check crashes, the code carries on as though it passed.",
          "fix": "Refuse access whenever the check can't finish.", "bad": "except Exception:\n    pass",
          "good": "except Exception:\n    raise HTTPException(401)"},
    643: {"title": "XPath query built from input", "why": "A quote in the value changes what the query selects.",
          "fix": "Pass the value as an XPath variable.", "bad": "root.xpath(f\"//u[@id='{id}']\")",
          "good": "root.xpath(\"//u[@id=$id]\", id=id)"},
    798: {"title": "Secret in the code", "why": "Everyone who can read the repository, or its history, has the key.",
          "fix": "Revoke it first. Then load the new one from the environment.", "bad": "API_KEY = \"...\"",
          "good": "API_KEY = os.environ[\"API_KEY\"]"},
    862: {"title": "Login check missing on one route",
          "why": "A sibling route asks for a login and this one does not, so the same data may be open to anyone.",
          "fix": "Add the check the sibling uses, or confirm the route should be public.",
          "bad": "@app.get(\"/notes/{id}/events\")\ndef events(id): ...",
          "good": "@app.get(\"/notes/{id}/events\")\ndef events(id, user=Depends(current_user)): ..."},
    916: {"title": "Passwords stored with a fast hash", "why": "If the database leaks, fast hashes can be guessed in bulk.",
          "fix": "Use argon2, bcrypt or scrypt.", "bad": "hashlib.sha256(password.encode())",
          "good": "argon2.PasswordHasher().hash(password)"},
    918: {"title": "Server address chosen by the caller",
          "why": "The request comes from inside your network, so it can reach services outsiders can't.",
          "fix": "Allow only known hosts.", "bad": "httpx.get(url)",
          "good": "if urlparse(url).hostname not in ALLOWED:\n    raise HTTPException(400)\nhttpx.get(url)"},
    942: {"title": "Any website may call this with the user's login",
          "why": "A page the user visits can read their data from your API.",
          "fix": "List the origins you own.", "bad": "allow_origins=[\"*\"], allow_credentials=True",
          "good": "allow_origins=[\"https://app.example.com\"], allow_credentials=True"},
    1392: {"title": "Default key or password", "why": "It is printed in public code, so anyone can use it to log in.",
           "fix": "Require a value at startup and refuse the default.",
           "bad": "SECRET = os.getenv(\"SECRET\", \"change-me\")", "good": "SECRET = os.environ[\"SECRET\"]"},
}
SAME = {23: 22, 36: 22, 73: 22, 77: 78, 80: 79, 95: 94, 328: 327, 326: 327, 338: 330, 319: 295, 259: 798, 321: 798}
DEPENDENCY = {"title": "Package with a known problem",
              "why": "A public advisory covers this version. The label says whether your code was found to call the "
                     "affected part.",
              "fix": "Upgrade to a fixed version and run your tests.", "bad": "", "good": ""}
SECRET = {**GUIDE[798], "title": "Possible credential in the code", "bad": "", "good": GUIDE[798]["good"]}


def cwe(f: Finding) -> int:
    value = f.extra.get("cwe", "")
    m = re.search(r"\d+", str(value[0] if isinstance(value, list) and value else value))
    return int(m[0]) if m else 0


def key(f: Finding) -> str:
    if f.scanner in ("deps", "secrets"):
        return f.scanner
    n = SAME.get(cwe(f), cwe(f))
    return str(n) if n in GUIDE else ""


def lookup(k: str) -> dict[str, str]:
    return {"deps": DEPENDENCY, "secrets": SECRET}.get(k) or GUIDE[int(k)]
