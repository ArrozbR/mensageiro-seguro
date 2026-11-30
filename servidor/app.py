import base64
import binascii
import hmac
import json
import os
import re
import time
from pathlib import Path

from cryptography import x509
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

DADOS = Path(os.environ.get("SERVIDOR_DADOS", "/dados"))
TOKEN_PROXY = os.environ.get("TOKEN_PROXY", "")

PADRAO_USUARIO = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
PADRAO_CN = re.compile(r"(?:^|,)CN=([^,]+)")

app = FastAPI(title="Mensageiro Seguro — servidor", docs_url=None, redoc_url=None, openapi_url=None)


def pasta_chaves() -> Path:
    p = DADOS / "chaves"
    p.mkdir(parents=True, exist_ok=True)
    return p


def caixa_de(usuario: str) -> Path:
    p = DADOS / "caixas" / usuario
    p.mkdir(parents=True, exist_ok=True)
    return p


def gravar_json(destino: Path, conteudo: dict) -> None:
    temporario = destino.with_suffix(".tmp")
    temporario.write_text(json.dumps(conteudo, ensure_ascii=False, indent=2), encoding="utf-8")
    temporario.replace(destino)


def validar_nome(nome: str) -> str:
    if not isinstance(nome, str) or not PADRAO_USUARIO.match(nome):
        raise HTTPException(400, "identificador de usuário inválido")
    return nome


@app.middleware("http")
async def exigir_proxy_e_certificado(request: Request, call_next):
    if request.url.path == "/saude":
        return await call_next(request)
    token = request.headers.get("x-proxy-token", "")
    if not TOKEN_PROXY or not hmac.compare_digest(token.encode(), TOKEN_PROXY.encode()):
        return JSONResponse({"detail": "requisição não veio do proxy"}, status_code=403)
    if request.headers.get("x-ssl-client-verify") != "SUCCESS":
        return JSONResponse({"detail": "certificado de cliente não verificado"}, status_code=403)
    achado = PADRAO_CN.search(request.headers.get("x-ssl-client-dn", ""))
    if not achado or not PADRAO_USUARIO.match(achado.group(1)):
        return JSONResponse({"detail": "identidade do certificado inválida"}, status_code=403)
    request.state.usuario = achado.group(1)
    request.state.serial = request.headers.get("x-ssl-client-serial", "").upper().lstrip("0")
    return await call_next(request)


@app.get("/saude")
def saude():
    return {"status": "ok"}


@app.get("/eu")
def eu(request: Request):
    return {"usuario": request.state.usuario, "serial": request.state.serial}


@app.post("/chaves", status_code=201)
async def publicar_chaves(request: Request):
    corpo = await request.json()
    pacote = corpo.get("pacote") if isinstance(corpo, dict) else None
    if not isinstance(pacote, dict) or not isinstance(corpo.get("assinatura"), str) or not isinstance(corpo.get("vinculo"), str):
        raise HTTPException(400, "pacote de chaves malformado")
    identificador = validar_nome(pacote.get("id"))
    if identificador != request.state.usuario:
        raise HTTPException(403, f"o certificado apresentado é de {request.state.usuario}, não de {identificador}")
    try:
        certificado = x509.load_pem_x509_certificate(pacote["certificado"].encode())
    except (KeyError, ValueError, AttributeError):
        raise HTTPException(400, "certificado do pacote ilegível")
    if format(certificado.serial_number, "X") != request.state.serial:
        raise HTTPException(403, "o certificado do pacote não é o mesmo usado na conexão")
    registro = {"pacote": pacote, "assinatura": corpo["assinatura"], "vinculo": corpo["vinculo"], "recebido_em": int(time.time())}
    gravar_json(pasta_chaves() / f"{identificador}.json", registro)
    return {"publicado": identificador}


@app.get("/chaves")
def listar_chaves():
    return {"usuarios": sorted(p.stem for p in pasta_chaves().glob("*.json"))}


@app.get("/chaves/{usuario}")
def obter_chaves(usuario: str):
    arquivo = pasta_chaves() / f"{validar_nome(usuario)}.json"
    if not arquivo.exists():
        raise HTTPException(404, "usuário sem chaves publicadas")
    return json.loads(arquivo.read_text(encoding="utf-8"))


@app.post("/mensagens", status_code=201)
async def depositar(request: Request):
    envelope = await request.json()
    cabecalho = envelope.get("cabecalho") if isinstance(envelope, dict) else None
    if not isinstance(cabecalho, dict):
        raise HTTPException(400, "envelope malformado")
    remetente = validar_nome(cabecalho.get("de"))
    destinatario = validar_nome(cabecalho.get("para"))
    if remetente != request.state.usuario:
        raise HTTPException(403, f"remetente do cabeçalho ({remetente}) difere do certificado ({request.state.usuario})")
    if not (pasta_chaves() / f"{destinatario}.json").exists():
        raise HTTPException(404, "destinatário desconhecido")
    try:
        identificador = base64.b64decode(cabecalho.get("id", ""), validate=True)
    except (binascii.Error, TypeError):
        raise HTTPException(400, "identificador da mensagem inválido")
    if len(identificador) != 16:
        raise HTTPException(400, "identificador da mensagem inválido")
    destino = caixa_de(destinatario) / f"{identificador.hex()}.json"
    if destino.exists():
        raise HTTPException(409, "mensagem já depositada")
    gravar_json(destino, envelope)
    return {"depositada": identificador.hex(), "para": destinatario}


@app.get("/mensagens")
def caixa_de_entrada(request: Request):
    arquivos = sorted(caixa_de(request.state.usuario).glob("*.json"), key=lambda p: p.stat().st_mtime)
    envelopes = []
    for arquivo in arquivos:
        try:
            envelopes.append({"arquivo": arquivo.stem, "envelope": json.loads(arquivo.read_text(encoding="utf-8"))})
        except (ValueError, OSError):
            envelopes.append({"arquivo": arquivo.stem, "envelope": None})
    return {"mensagens": envelopes}


@app.delete("/mensagens/{arquivo}")
def confirmar(arquivo: str, request: Request):
    if not re.fullmatch(r"[0-9a-f]{32}", arquivo):
        raise HTTPException(400, "identificador inválido")
    alvo = caixa_de(request.state.usuario) / f"{arquivo}.json"
    if not alvo.exists():
        raise HTTPException(404, "mensagem inexistente")
    alvo.unlink()
    return {"removida": arquivo}
