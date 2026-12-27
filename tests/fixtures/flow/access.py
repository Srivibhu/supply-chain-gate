import os
import httpx, requests
from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse

app = FastAPI()

@app.get("/f")
def path_bad(name: str):
    # ruleid: flow-path-traversal
    return FileResponse("/data/" + name)

@app.get("/f2")
def path_bad_open(name: str = "x"):
    # ruleid: flow-path-traversal
    return open(f"/data/{name}").read()

@app.get("/g")
def path_ok(name: str):
    # ok: flow-path-traversal
    return FileResponse("/data/" + os.path.basename(name))

@app.get("/s")
def ssrf_bad(url: str):
    # ruleid: flow-ssrf
    return requests.get(url, timeout=5).text

@app.get("/s2")
async def ssrf_bad_httpx(url: str):
    # ruleid: flow-ssrf
    return httpx.get(url)

@app.get("/t")
def ssrf_ok(q: str):
    # ok: flow-ssrf
    return requests.get("https://api.example.com/search", params={"q": q}, timeout=5).json()

@app.get("/r")
def redirect_bad(next: str):
    # ruleid: flow-open-redirect
    return RedirectResponse(next)

@app.get("/r2")
def redirect_ok():
    # ok: flow-open-redirect
    return RedirectResponse("/home")
