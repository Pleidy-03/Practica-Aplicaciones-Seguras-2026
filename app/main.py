import sqlite3
import logging
#Solo para comprobar que funciona el action
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import secrets
import os
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s"
)

log = logging.getLogger("seguridad")

app = FastAPI(title="Aplicaciones Seguras UTP")
@app.exception_handler(HTTPException)
async def registrar_error_http(request: Request, exc: HTTPException):
    if exc.status_code == 403:
        log.warning("acceso_denegado ruta=%s", request.url.path)

    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail}
    )

@app.exception_handler(Exception)
async def registrar_error_500(request: Request, exc: Exception):
    log.error("error_interno ruta=%s", request.url.path)

    return JSONResponse(
        status_code=500,
        content={"detail": "Error interno del servidor"}
    )

@app.get("/health")
def health():
    return {"status": "ok"}


@app.middleware("http")
async def cabeceras_seguras(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response

def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [(1, "Análisis estático"), (2, "Revisión de código")],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/modulos")
def list_modules():
    database = build_catalog()
    try:
        rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
       log.warning("modulo_no_encontrado")    
       raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


class Credenciales(BaseModel):
    usuario: str
    password: str


@app.post("/login-demo")
def login_demo(datos: Credenciales):
    usuario_valido = os.environ.get("DEMO_USER")
    password_valida = os.environ.get("DEMO_PASSWORD")

    if not usuario_valido or not password_valida:
        raise HTTPException(
            status_code=503,
            detail="Autenticación de prueba no configurada"
        )

    if not (
        secrets.compare_digest(datos.usuario, usuario_valido)
        and secrets.compare_digest(datos.password, password_valida)
    ):
        log.warning("login_fallido")
        raise HTTPException(
            status_code=401,
            detail="Credenciales incorrectas"
        )

    return {"mensaje": "Inicio de sesión correcto"}
        

  
