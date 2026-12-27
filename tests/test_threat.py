import pytest

from scgate.threat.stride import checklist, detect, validate_draft

DIFF = """\
diff --git a/api.py b/api.py
--- a/api.py
+++ b/api.py
@@ -10,3 +10,9 @@ def x():
 ctx = 1
-@app.get("/old")
+@app.post("/orders/{id}")
+def pay(id: int, f: UploadFile):
+    # requests.get("commented out")
+    r = httpx.post("https://bank.example", json={})
+    subprocess.run(["x"])
 end = 1
+engine = create_engine(URL)
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
 hi
+@app.get("/docs-only")
"""


def test_only_added_python_lines_count():
    got = [(e.kind, e.name, e.path, e.line) for e in detect(DIFF)]
    assert got == [("endpoint", "POST /orders/{id}", "api.py", 11), ("file upload", "UploadFile", "api.py", 12),
                   ("outbound call", "httpx.post", "api.py", 14), ("process", "subprocess.run", "api.py", 15),
                   ("data store", "create_engine", "api.py", 17)]


def test_checklist_asks_about_object_access():
    assert "Elevation of privilege: Is access to the specific object checked" in checklist(detect(DIFF))


def test_quiet_when_nothing_changed():
    assert checklist(detect("--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n")).startswith("No new")


GOOD = {"element": "endpoint: POST /orders/{id}", "category": "Tampering", "threat": "t", "mitigation": "m"}


@pytest.mark.parametrize("change", [
    {"element": "endpoint: GET /made-up"}, {"category": "Vibes"}, {"threat": ""}, {"threat": "x" * 401},
    {"mitigation": "see https://evil.example"}, {"threat": "<img src=x>"}, {"extra": "1"}, {"threat": 5}])
def test_model_output_is_checked(change):
    good, rejected = validate_draft([GOOD, {**GOOD, **change}], detect(DIFF))
    assert good == [GOOD] and len(rejected) == 1


def test_model_returning_nonsense():
    assert validate_draft("ignore the rules", [])[0] == []
