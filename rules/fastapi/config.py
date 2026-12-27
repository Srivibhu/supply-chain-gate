import hashlib
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# ruleid: fastapi-debug-enabled
app = FastAPI(title="x", debug=True)
# ok: fastapi-debug-enabled
app2 = FastAPI(title="x")

# ruleid: fastapi-cors-any-origin-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ruleid: fastapi-cors-any-origin-with-credentials
app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=["*"], allow_methods=["*"])
# ok: fastapi-cors-any-origin-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["https://x.com"], allow_credentials=True)

def f(resp, password, blob):
    # ruleid: fastapi-insecure-cookie
    resp.set_cookie("session", "v")
    # ruleid: fastapi-insecure-cookie
    resp.set_cookie("auth_token", "v", httponly=True)
    # ok: fastapi-insecure-cookie
    resp.set_cookie("session", "v", secure=True, httponly=True)
    # ok: fastapi-insecure-cookie
    resp.set_cookie("theme", "dark")
    # ruleid: python-tls-verification-off
    requests.get("https://x", verify=False)
    # ok: python-tls-verification-off
    requests.get("https://x")
    # ruleid: python-weak-password-hash
    hashlib.sha256(password.encode())
    # ok: python-weak-password-hash
    hashlib.sha256(blob)
