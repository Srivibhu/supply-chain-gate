import asyncio, html, os, shlex, subprocess
import jinja2
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from sqlalchemy import text

app = FastAPI()

@app.get("/a")
def sql_bad(name: str, db=None):
    # ruleid: fastapi-sql-injection
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")

@app.get("/a2")
async def sql_bad_through_variable(name: str, db=None):
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    # ruleid: fastapi-sql-injection
    return await db.execute(q)

@app.get("/b")
def sql_ok(name: str, db=None):
    # ok: fastapi-sql-injection
    return db.execute(text("SELECT * FROM users WHERE name = :n"), {"n": name})

@app.get("/b2")
def sql_ok_number(n: str, db=None):
    # ok: fastapi-sql-injection
    return db.execute(f"SELECT * FROM users LIMIT {int(n)}")

def not_a_route(name, db):
    # ok: fastapi-sql-injection
    return db.execute("SELECT * FROM t WHERE x = '" + name + "'")

@app.post("/c")
def cmd_bad(host: str):
    # ruleid: fastapi-command-injection
    subprocess.run(f"ping {host}", shell=True)
    # ruleid: fastapi-command-injection
    os.system("ping " + host)

@app.post("/d")
def cmd_ok(host: str):
    # ok: fastapi-command-injection
    subprocess.run(["ping", host])
    # ok: fastapi-command-injection
    os.system("ping " + shlex.quote(host))

@app.post("/e")
def code_bad(expr: str):
    # ruleid: fastapi-code-injection
    eval(expr)
    # ruleid: fastapi-code-injection
    return jinja2.Template(expr).render()

@app.post("/f")
def code_ok(expr: str):
    # ok: fastapi-code-injection
    return jinja2.Template("{{ e }}").render(e=expr)

@app.get("/g")
def html_bad(name: str):
    # ruleid: fastapi-html-injection
    return HTMLResponse(f"<h1>{name}</h1>")

@app.get("/h")
def html_ok(name: str):
    # ok: fastapi-html-injection
    return HTMLResponse(f"<h1>{html.escape(name)}</h1>")

@app.put("/i")
def sql_ok_query_builder(user_id: int, name: str, db=None):
    # ok: fastapi-sql-injection
    db.execute(users.update().where(users.c.id == user_id), {"name": name})
    q = select(User).where(User.name == name)
    # ok: fastapi-sql-injection
    return db.execute(q)

import flask
from flask import request

@app.route("/j")
def flask_sql_bad():
    # ruleid: fastapi-sql-injection
    db.execute("SELECT * FROM users WHERE name = '" + request.args.get("n") + "'")
    # ok: fastapi-sql-injection
    db.execute("SELECT * FROM users WHERE name = ?", (request.args.get("n"),))

def django_view(request):
    # ruleid: fastapi-sql-injection
    cursor.execute(f"SELECT * FROM users WHERE name = '{request.GET['n']}'")
    # ok: fastapi-sql-injection
    cursor.execute("SELECT * FROM users WHERE name = %s", [request.GET["n"]])
