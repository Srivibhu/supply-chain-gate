from scgate.scan.authz import scan

SESSIONS = '''
from fastapi import APIRouter, Depends
router = APIRouter(prefix="/api/sessions")
@router.get("/{sid}")
def one(sid: str, user=Depends(require_user)): ...
'''
EVENTS = '''
from fastapi import APIRouter, Depends
router = APIRouter(prefix="/api/sessions")
@router.get("/{sid}/events")
def events(sid: str, db=Depends(get_db)): ...
'''


def ids(root):
    return [(f.rule_id, f.path) for f in scan(root)]


def test_sibling_route_in_another_file_without_auth(tree):
    """Real case: one router checked the user and two others on the same resource did not."""
    got = scan(tree({"sessions.py": SESSIONS, "events.py": EVENTS}))
    assert [(f.rule_id, f.path, f.line) for f in got] == [("inconsistent-auth", "events.py", 4)]
    assert "sessions.py:4" in got[0].message


def test_fixed_version_is_quiet(tree):
    assert ids(tree({"s.py": SESSIONS, "e.py": EVENTS.replace("get_db", "require_user")})) == []


def test_resource_that_is_public_everywhere_is_quiet(tree):
    assert ids(tree({"e.py": EVENTS})) == []


def test_other_ways_to_protect_a_route(tree):
    for change in [('APIRouter(prefix="/api/sessions")', 'APIRouter(prefix="/api/sessions", dependencies=[Depends(require_user)])'),
                   ('"/{sid}/events")', '"/{sid}/events", dependencies=[Depends(require_user)])'),
                   ("db=Depends(get_db)", "user: CurrentUser"),
                   ("): ...", "):\n    return verify_token(sid)")]:
        assert ids(tree({"s.py": SESSIONS, "e.py": EVENTS.replace(*change)})) == [], change


def test_auth_added_when_the_router_is_included(tree):
    main = "from fastapi import FastAPI, Depends\nimport events\napp = FastAPI()\napp.include_router(events.router, dependencies=[Depends(require_user)])\n"
    assert ids(tree({"s.py": SESSIONS, "events.py": EVENTS, "main.py": main})) == []


def test_bare_ids_in_different_files_are_not_compared(tree):
    a, b = (x.replace('prefix="/api/sessions"', "") for x in (SESSIONS, EVENTS))
    assert ids(tree({"s.py": a, "e.py": b})) == []


LOGIN = 'def login():\n    return redirect(f"https://x.example/authorize?client_id={C}&response_type=code")\n'


def test_oauth_state(tree):
    assert ids(tree({"a.py": LOGIN})) == [("oauth-login-without-state", "a.py")]
    assert ids(tree({"a.py": LOGIN.replace("=code", "=code&state={s}")})) == []


FLASK = """
from flask import Blueprint
bp = Blueprint("notes", __name__, url_prefix="/notes")
@bp.route("/<int:nid>")
@login_required
def show(nid): ...
@bp.route("/<int:nid>/export")
def export(nid): ...
"""


def test_flask(tree):
    got = scan(tree({"a.py": FLASK}))
    assert [(f.rule_id, f.line) for f in got] == [("inconsistent-auth", 7)]


def test_flask_hook_that_checks_every_request(tree):
    hook = "\n@bp.before_request\n@login_required\ndef check(): ...\n"
    assert ids(tree({"a.py": FLASK + hook})) == []
