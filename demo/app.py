"""A small, deliberately vulnerable API for showing the gate. Never deploy it."""
import requests
import yaml
from fastapi import FastAPI

app = FastAPI(title="gate demo")


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/status")
def status():
    return {"code": requests.get("https://example.com", timeout=5).status_code}


@app.post("/config")
def config(body: dict):
    return yaml.safe_load(body.get("text", ""))
