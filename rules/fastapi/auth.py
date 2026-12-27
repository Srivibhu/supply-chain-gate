import logging, os, pickle
import jwt, yaml
from fastapi import Depends, FastAPI

app = FastAPI()
log = logging.getLogger()

def f(tok, raw, key, api_key, user):
    # ruleid: jwt-signature-not-checked
    jwt.decode(tok, options={"verify_signature": False})
    # ok: jwt-signature-not-checked
    jwt.decode(tok, key, algorithms=["HS256"])
    # ruleid: hardcoded-jwt-secret
    jwt.encode({"sub": 1}, "changeme", algorithm="HS256")
    # ok: hardcoded-jwt-secret
    jwt.encode({"sub": 1}, os.environ["KEY"], algorithm="HS256")
    # ruleid: unsafe-deserialization
    pickle.loads(raw)
    # ruleid: unsafe-deserialization
    yaml.load(raw, Loader=yaml.FullLoader)
    # ok: unsafe-deserialization
    yaml.load(raw, Loader=yaml.SafeLoader)
    # ok: unsafe-deserialization
    yaml.safe_load(raw)
    # ruleid: secret-in-log
    log.info("key %s", api_key)
    # ruleid: secret-in-log
    log.warning(f"login {user.password}")
    # ok: secret-in-log
    log.info("user %s", user.id)

# ruleid: fastapi-write-route-without-auth
@app.post("/items")
def create(name: str):
    return name

# ok: fastapi-write-route-without-auth
@app.post("/items2")
def create2(name: str, user=Depends(f)):
    return name

# ok: fastapi-write-route-without-auth
@app.get("/items3")
def read():
    return 1

# ruleid: swallowed-exception-in-auth
def verify_user(tok):
    try:
        jwt.decode(tok, "k", algorithms=["HS256"])
    except Exception:
        pass
    return True

# ok: swallowed-exception-in-auth
def verify_user2(tok):
    try:
        return jwt.decode(tok, "k", algorithms=["HS256"])
    except Exception:
        return None

# ruleid: known-default-signing-key
A = os.environ.get("JWT_SECRET", "dev-secret-change-in-production")
# ruleid: known-default-signing-key
B = os.getenv("FLASK_SECRET_KEY", "dev-secret")
# ok: known-default-signing-key
C = os.environ.get("JWT_SECRET", "")
# ok: known-default-signing-key
D = os.environ.get("JWT_ALGORITHM", "HS256")
# ok: known-default-signing-key
E = os.environ["JWT_SECRET"]

def check(token, users):
    # ruleid: login-shortcut-with-fixed-token
    if token == "letmein":
        return users[0]
    # ok: login-shortcut-with-fixed-token
    if token == "":
        return None
    # ok: login-shortcut-with-fixed-token
    if token == "undefined":
        raise ValueError("no token")

class Settings(BaseSettings):
    # ruleid: signing-key-in-settings
    SECRET_KEY: str = "not-a-real-key"
    # ok: signing-key-in-settings
    JWT_SECRET: str = ""

def seed(pw):
    # ruleid: fixed-password-for-new-user
    create_user(UserCreate(username="admin", password="hunter22"))
    # ok: fixed-password-for-new-user
    create_user(username="admin", password=pw)
