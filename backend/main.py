import os, json, sqlite3, base64
from pathlib import Path
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import jwt
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any, Dict, List, Optional
from cryptography.fernet import Fernet, InvalidToken

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "app.db"
JWT_SECRET = os.getenv("JWT_SECRET","dev_secret")
JWT_ALG = "HS256"
FERNET_KEY_FILE = APP_DIR / "secret.key"
if FERNET_KEY_FILE.exists():
    FERNET_KEY = FERNET_KEY_FILE.read_text().strip().encode()
else:
    FERNET_KEY = Fernet.generate_key()
    FERNET_KEY_FILE.write_text(FERNET_KEY.decode())
FERNET = Fernet(FERNET_KEY)

DEFAULT_COLUMNS = [
    {"key":"Firma","name":"Firma","type":"text"},
    {"key":"NIPT","name":"NIPT","type":"text"},
    {"key":"Emri","name":"Emri","type":"text"},
    {"key":"Email","name":"Email","type":"text"},
    {"key":"Telefoni","name":"Telefoni","type":"text"},
    {"key":"Password","name":"Password","type":"text","secret":True},
    {"key":"Shenime","name":"Shënime","type":"text"}
]

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    c = db().cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE,password_hash TEXT,role TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS schema_store(id INTEGER PRIMARY KEY CHECK(id=1),cols_json TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS rows_store(id INTEGER PRIMARY KEY AUTOINCREMENT,data_json TEXT)")
    # seed admin
    cur = db().cursor()
    cur.execute("SELECT COUNT(*) n FROM users")
    if cur.fetchone()["n"]==0:
        salt="qenani"; pw=sha256(("rubin123"+salt).encode()).hexdigest()
        cur.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",("rubin",pw,"admin"))
        db().commit()
    cur.execute("SELECT COUNT(*) n FROM schema_store")
    if cur.fetchone()["n"]==0:
        cur.execute("INSERT INTO schema_store(id,cols_json) VALUES(1,?)",(json.dumps(DEFAULT_COLUMNS),))
        db().commit()

def token_for(u, role):
    now = datetime.utcnow()
    payload = {"sub": u, "role": role, "iat": int(now.timestamp()), "exp": int((now + timedelta(hours=24)).timestamp())}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)

def auth_user(req: Request):
    auth = req.headers.get("Authorization","")
    if not auth.startswith("Bearer "): raise HTTPException(401,"Missing token")
    tok = auth.split(" ",1)[1]
    try:
        p = jwt.decode(tok, JWT_SECRET, algorithms=[JWT_ALG])
    except Exception: raise HTTPException(401,"Invalid token")
    return {"username": p.get("sub"), "role": p.get("role")}

def require_admin(user=Depends(auth_user)):
    if user["role"]!="admin": raise HTTPException(403,"Admin only")
    return user

def encrypt_if_secret(key, val, cols):
    col = next((x for x in cols if x["key"]==key), None)
    if col and col.get("secret"):
        return "enc:"+FERNET.encrypt((val or "").encode()).decode()
    return val or ""

def decrypt_if_secret(key, val, cols, reveal=False):
    col = next((x for x in cols if x["key"]==key), None)
    if not col or not col.get("secret"): return val
    if not val: return ""
    if not val.startswith("enc:"): return val
    try:
        plain = FERNET.decrypt(val[4:].encode()).decode()
    except InvalidToken:
        plain = ""
    return plain if reveal else ("••••••" if plain else "")

class LoginIn(BaseModel):
    username: str
    password: str

class ColumnIn(BaseModel):
    name: str
    type: Optional[str] = "text"
    secret: Optional[bool] = False

class ColumnRename(BaseModel):
    new_name: str

class RowIn(BaseModel):
    data: Dict[str, Any]

class RowsDeleteIn(BaseModel):
    ids: List[int]

app = FastAPI(title="Qenani Fullstack")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def startup():
    init_db()

@app.post("/api/auth/login")
def login(body: LoginIn):
    c = db().cursor()
    c.execute("SELECT * FROM users WHERE username=?", (body.username,))
    u = c.fetchone()
    if not u: raise HTTPException(401,"Invalid credentials")
    if sha256((body.password+"qenani").encode()).hexdigest()!=u["password_hash"]:
        raise HTTPException(401,"Invalid credentials")
    return {"token": token_for(u["username"], u["role"]), "user": {"username": u["username"], "role": u["role"]}}

@app.get("/api/schema")
def schema(user=Depends(auth_user)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); r = c.fetchone()
    return {"columns": json.loads(r["cols_json"])}

@app.post("/api/schema/columns")
def add_col(col: ColumnIn, user=Depends(require_admin)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); r = c.fetchone()
    cols = json.loads(r["cols_json"])
    key = "".join(ch for ch in col.name.replace(" ","_") if ch.isalnum() or ch=="_")[:32] or "Kolone"
    if any(x["key"]==key for x in cols): raise HTTPException(400,"Column exists")
    cols.append({"key":key,"name":col.name,"type":col.type,"secret":bool(col.secret)})
    c.execute("UPDATE schema_store SET cols_json=? WHERE id=1",(json.dumps(cols),)); db().commit()
    return {"columns": cols}

@app.put("/api/schema/columns/{key}")
def ren_col(key: str, body: ColumnRename, user=Depends(require_admin)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); r = c.fetchone()
    cols = json.loads(r["cols_json"]); found=False
    for x in cols:
        if x["key"]==key: x["name"]=body.new_name; found=True; break
    if not found: raise HTTPException(404,"Column not found")
    c.execute("UPDATE schema_store SET cols_json=? WHERE id=1",(json.dumps(cols),)); db().commit()
    return {"columns": cols}

@app.get("/api/rows")
def list_rows(include_secrets: bool=False, user=Depends(auth_user)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); cols = json.loads(c.fetchone()["cols_json"])
    c.execute("SELECT id,data_json FROM rows_store ORDER BY id ASC")
    out=[]; 
    for r in c.fetchall():
        data = json.loads(r["data_json"])
        view = {k: decrypt_if_secret(k, v, cols, reveal=(include_secrets and user['role']=='admin')) for k,v in data.items()}
        out.append({"id": r["id"], **view})
    return {"rows": out}

@app.post("/api/rows")
def add_row(body: RowIn, user=Depends(auth_user)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); cols = json.loads(c.fetchone()["cols_json"])
    data = {}
    for col in cols:
        k=col["key"]; data[k]=encrypt_if_secret(k, str(body.data.get(k, "")), cols)
    c.execute("INSERT INTO rows_store(data_json) VALUES(?)",(json.dumps(data),)); rid=c.lastrowid; db().commit()
    return {"id": rid}

@app.put("/api/rows/{rid}")
def upd_row(rid: int, body: RowIn, user=Depends(auth_user)):
    c = db().cursor(); c.execute("SELECT cols_json FROM schema_store WHERE id=1"); cols = json.loads(c.fetchone()["cols_json"])
    c.execute("SELECT id,data_json FROM rows_store WHERE id=?",(rid,)); r=c.fetchone()
    if not r: raise HTTPException(404,"Row not found")
    data=json.loads(r["data_json"]); 
    for k,v in body.data.items(): data[k]=encrypt_if_secret(k, str(v), cols)
    c.execute("UPDATE rows_store SET data_json=? WHERE id=?", (json.dumps(data), rid)); db().commit()
    return {"ok": True}

@app.post("/api/rows/delete")
def del_rows(body: RowsDeleteIn, user=Depends(require_admin)):
    if not body.ids: return {"ok": True}
    qmarks=",".join("?" for _ in body.ids)
    c = db().cursor(); c.execute(f"DELETE FROM rows_store WHERE id IN ({qmarks})", body.ids); db().commit()
    return {"ok": True}

# serve frontend
FRONT = (APP_DIR.parent / "frontend")
app.mount("/static", StaticFiles(directory=str(FRONT)), name="static")
@app.get("/", response_class=HTMLResponse)
def index():
    return (FRONT/"index.html").read_text(encoding="utf-8")
