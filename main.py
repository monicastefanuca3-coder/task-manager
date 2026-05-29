import os
import re
import sqlite3
import jwt
import hashlib
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from passlib.context import CryptContext
from pydantic import BaseModel, Field, field_validator

# ---------------------------------------------------------------------------
# Configurare
# ---------------------------------------------------------------------------

load_dotenv()

SECRET_KEY = os.environ.get("SECRET_KEY", "cheie-dev-de-inlocuit-obligatoriu-in-productie")
ALGORITHM = os.environ.get("ALGORITHM", "HS256")
EXPIRARE_TOKEN_MINUTE = int(os.environ.get("EXPIRARE_TOKEN_MINUTE", "30"))
DATABASE_PATH = os.environ.get("DATABASE_PATH", "sarcini.db")

context_parola = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_schema = OAuth2PasswordBearer(tokenUrl="autentificare")

# ---------------------------------------------------------------------------
# Baza de date
# ---------------------------------------------------------------------------

def initializeaza_db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS utilizatori (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            parola_hash TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sarcini (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            titlu TEXT NOT NULL,
            descriere TEXT,
            finalizata INTEGER DEFAULT 0,
            utilizator_id INTEGER NOT NULL,
            data_crearii TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (utilizator_id) REFERENCES utilizatori(id)
        )
    """)
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
    finally:
        conn.close()


@asynccontextmanager
async def durata_de_viata(app: FastAPI):
    initializeaza_db()
    yield


# ---------------------------------------------------------------------------
# Aplicatia
# ---------------------------------------------------------------------------

app = FastAPI(title="TaskFlow", version="1.0.0", lifespan=durata_de_viata)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5500",
        "http://127.0.0.1:5500",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "null",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Modele Pydantic
# ---------------------------------------------------------------------------

EMAIL_REGEX = re.compile(
    r'^[a-zA-Z0-9][a-zA-Z0-9._%+\-]*@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
)


class UtilizatorInregistrare(BaseModel):
    email: str = Field(min_length=5, max_length=100)
    parola: str = Field(min_length=8, max_length=100)

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: str) -> str:
        v = v.strip()
        if not EMAIL_REGEX.match(v):
            raise ValueError("Adresa de email nu este validă.")
        if v.startswith("@") or v.endswith(".") or v.endswith("@"):
            raise ValueError("Adresa de email nu este validă.")
        local, domain = v.split("@", 1)
        if not local or not domain or "." not in domain:
            raise ValueError("Adresa de email nu este validă.")
        if domain.startswith(".") or domain.endswith("."):
            raise ValueError("Adresa de email nu este validă.")
        return v.lower()

    @field_validator("parola")
    @classmethod
    def parola_puternica(cls, v: str) -> str:
        errors = []
        if len(v) < 8:
            errors.append("cel puțin 8 caractere")
        if not any(c.isupper() for c in v):
            errors.append("cel puțin o literă mare")
        if not any(c.isdigit() for c in v):
            errors.append("cel puțin o cifră")
        if not any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?/~`\'"\\' for c in v):
            errors.append("cel puțin un simbol (!@#$%^&* etc.)")
        if errors:
            raise ValueError("Parola trebuie să conțină: " + ", ".join(errors) + ".")
        return v


class SarcinaCreare(BaseModel):
    titlu: str = Field(min_length=1, max_length=200)
    descriere: Optional[str] = Field(default=None, max_length=1000)


class SarcinaActualizare(BaseModel):
    titlu: Optional[str] = Field(default=None, min_length=1, max_length=200)
    descriere: Optional[str] = Field(default=None, max_length=1000)
    finalizata: Optional[bool] = None


# ---------------------------------------------------------------------------
# Functii utilitare
# ---------------------------------------------------------------------------

def hasheaza_parola(parola: str) -> str:
    print("PREHASH ACTIV")
    parola_prehash = hashlib.sha256(
        parola.encode("utf-8")
    ).hexdigest()

    return context_parola.hash(parola_prehash)


def verifica_parola(parola: str, hash_parola: str) -> bool:
    parola_prehash = hashlib.sha256(
        parola.encode("utf-8")
    ).hexdigest()

    return context_parola.verify(
        parola_prehash,
        hash_parola
    )


def creeaza_token(date: dict) -> str:
    date_copie = date.copy()
    date_copie["exp"] = datetime.now(timezone.utc) + timedelta(minutes=EXPIRARE_TOKEN_MINUTE)
    return jwt.encode(date_copie, SECRET_KEY, algorithm=ALGORITHM)


def get_utilizator_curent(
    token: str = Depends(oauth2_schema),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if not email:
            raise HTTPException(status_code=401, detail="Token invalid.")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expirat. Autentificați-vă din nou.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token invalid.")

    utilizator = db.execute(
        "SELECT * FROM utilizatori WHERE email = ?", (email,)
    ).fetchone()
    if not utilizator:
        raise HTTPException(status_code=401, detail="Utilizatorul nu există.")
    return utilizator


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/healthz")
def health_check():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Endpoint-uri: autentificare
# ---------------------------------------------------------------------------

@app.post("/inregistrare", status_code=201)
def inregistrare(utilizator: UtilizatorInregistrare, db: sqlite3.Connection = Depends(get_db)):
    existent = db.execute(
        "SELECT id FROM utilizatori WHERE email = ?", (utilizator.email,)
    ).fetchone()
    if existent:
        raise HTTPException(status_code=400, detail="Această adresă de email este deja înregistrată.")

    db.execute(
        "INSERT INTO utilizatori (email, parola_hash) VALUES (?, ?)",
        (utilizator.email, hasheaza_parola(utilizator.parola)),
    )
    db.commit()
    return {"mesaj": f"Contul pentru {utilizator.email} a fost creat cu succes."}


@app.post("/autentificare")
def autentificare(
    formular: OAuth2PasswordRequestForm = Depends(),
    db: sqlite3.Connection = Depends(get_db),
):
    utilizator = db.execute(
        "SELECT * FROM utilizatori WHERE email = ?", (formular.username,)
    ).fetchone()
    if not utilizator or not verifica_parola(formular.password, utilizator["parola_hash"]):
        raise HTTPException(status_code=401, detail="Email sau parolă incorectă.")

    token = creeaza_token({"sub": utilizator["email"]})
    return {"access_token": token, "token_type": "bearer"}


# ---------------------------------------------------------------------------
# Endpoint-uri: utilizator curent
# ---------------------------------------------------------------------------

@app.get("/utilizatori/eu")
def profil_eu(utilizator_curent=Depends(get_utilizator_curent)):
    return {
        "id": utilizator_curent["id"],
        "email": utilizator_curent["email"],
    }


# ---------------------------------------------------------------------------
# Endpoint-uri: sarcini
# ---------------------------------------------------------------------------

@app.get("/sarcini")
def obtine_sarcini(
    doar_nefinalizate: bool = False,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    if doar_nefinalizate:
        sarcini = db.execute(
            "SELECT * FROM sarcini WHERE utilizator_id = ? AND finalizata = 0 ORDER BY id DESC",
            (utilizator_curent["id"],),
        ).fetchall()
    else:
        sarcini = db.execute(
            "SELECT * FROM sarcini WHERE utilizator_id = ? ORDER BY id DESC",
            (utilizator_curent["id"],),
        ).fetchall()
    return [dict(s) for s in sarcini]


@app.get("/sarcini/{sarcina_id}")
def obtine_sarcina(
    sarcina_id: int,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    sarcina = db.execute(
        "SELECT * FROM sarcini WHERE id = ? AND utilizator_id = ?",
        (sarcina_id, utilizator_curent["id"]),
    ).fetchone()
    if not sarcina:
        raise HTTPException(status_code=404, detail="Sarcina nu a fost găsită.")
    return dict(sarcina)


@app.post("/sarcini", status_code=201)
def creeaza_sarcina(
    sarcina: SarcinaCreare,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    data_crearii = datetime.now().isoformat()
    cursor = db.execute(
        "INSERT INTO sarcini (titlu, descriere, utilizator_id, data_crearii) VALUES (?, ?, ?, ?)",
        (sarcina.titlu, sarcina.descriere, utilizator_curent["id"], data_crearii),
    )
    db.commit()
    sarcina_noua = db.execute(
        "SELECT * FROM sarcini WHERE id = ?", (cursor.lastrowid,)
    ).fetchone()
    return dict(sarcina_noua)


@app.put("/sarcini/{sarcina_id}")
def actualizeaza_sarcina(
    sarcina_id: int,
    date: SarcinaActualizare,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    sarcina = db.execute(
        "SELECT * FROM sarcini WHERE id = ? AND utilizator_id = ?",
        (sarcina_id, utilizator_curent["id"]),
    ).fetchone()
    if not sarcina:
        raise HTTPException(status_code=404, detail="Sarcina nu a fost găsită.")

    sarcina_dict = dict(sarcina)
    titlu_nou = date.titlu if date.titlu is not None else sarcina_dict["titlu"]
    descriere_noua = date.descriere if date.descriere is not None else sarcina_dict["descriere"]
    finalizata_noua = int(date.finalizata) if date.finalizata is not None else sarcina_dict["finalizata"]

    db.execute(
        "UPDATE sarcini SET titlu = ?, descriere = ?, finalizata = ? WHERE id = ?",
        (titlu_nou, descriere_noua, finalizata_noua, sarcina_id),
    )
    db.commit()
    return dict(db.execute("SELECT * FROM sarcini WHERE id = ?", (sarcina_id,)).fetchone())


@app.patch("/sarcini/{sarcina_id}/finalizeaza")
def finalizeaza_sarcina(
    sarcina_id: int,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    sarcina = db.execute(
        "SELECT * FROM sarcini WHERE id = ? AND utilizator_id = ?",
        (sarcina_id, utilizator_curent["id"]),
    ).fetchone()

    if not sarcina:
        raise HTTPException(status_code=404, detail="Sarcina nu a fost găsită.")

    stare_noua = 0 if sarcina["finalizata"] == 1 else 1

    db.execute(
        "UPDATE sarcini SET finalizata = ? WHERE id = ?",
        (stare_noua, sarcina_id),
    )

    db.commit()

    return dict(
        db.execute(
            "SELECT * FROM sarcini WHERE id = ?",
            (sarcina_id,),
        ).fetchone()
    )

@app.delete("/sarcini/{sarcina_id}")
def sterge_sarcina(
    sarcina_id: int,
    db: sqlite3.Connection = Depends(get_db),
    utilizator_curent=Depends(get_utilizator_curent),
):
    sarcina = db.execute(
        "SELECT * FROM sarcini WHERE id = ? AND utilizator_id = ?",
        (sarcina_id, utilizator_curent["id"]),
    ).fetchone()
    if not sarcina:
        raise HTTPException(status_code=404, detail="Sarcina nu a fost găsită.")

    db.execute("DELETE FROM sarcini WHERE id = ?", (sarcina_id,))
    db.commit()
    return {"mesaj": f"Sarcina cu ID-ul {sarcina_id} a fost ștearsă."}


# ---------------------------------------------------------------------------
# Fisiere statice — TREBUIE SA FIE ULTIMUL
# ---------------------------------------------------------------------------
app.mount("/", StaticFiles(directory="static", html=True), name="static")