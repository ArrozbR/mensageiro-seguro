import argparse
import getpass
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from requests.adapters import HTTPAdapter

import cripto
from cripto import (
    ChavesUsuario, ChaveAlterada, Confianca, MensagemRecusada, PacoteInvalido, SenhaIncorreta,
    abrir_cofre, abrir_envelope, b64d, criar_csr, fechar_cofre, formatar_impressao, impressao_do_publicado,
    montar_envelope, montar_pacote, publica_bruta, validar_certificado_usuario, validar_pacote,
)

URL = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443").rstrip("/")
PUBLICO = Path(os.environ.get("MENSAGEIRO_PUBLICO", "/publico"))
USUARIOS = Path(os.environ.get("MENSAGEIRO_USUARIOS", "/usuarios"))
PEDIDOS = Path(os.environ.get("MENSAGEIRO_PEDIDOS", "/pedidos"))
DOMINIO_EMAIL = os.environ.get("DOMINIO_EMAIL", "cerradosaude.lab")

PADRAO_USUARIO = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


class Falha(Exception):
    pass


def validar_nome(nome: str) -> str:
    if not nome or not PADRAO_USUARIO.match(nome):
        raise Falha(f"identificador de usuário inválido: {nome!r}")
    return nome


def senha_de(usuario: str, nova: bool = False) -> str:
    variavel = f"SENHA_{usuario.upper()}"
    if os.environ.get(variavel):
        return os.environ[variavel]
    if not sys.stdin.isatty():
        raise Falha(f"informe a senha de {usuario} na variável {variavel} ou execute com terminal interativo")
    senha = getpass.getpass(f"senha de {usuario}: ")
    if nova:
        if len(senha) < 8:
            raise Falha("a senha precisa ter pelo menos 8 caracteres")
        if getpass.getpass("confirme a senha: ") != senha:
            raise Falha("as senhas não conferem")
    return senha


def registrar_log(usuario: str, texto: str) -> None:
    pasta = USUARIOS / usuario
    pasta.mkdir(parents=True, exist_ok=True)
    with open(pasta / "registro.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {texto}\n")


@contextmanager
def credencial_temporaria(certificado_pem: str, chave):
    senha = secrets.token_hex(32)
    pasta = "/dev/shm" if os.path.isdir("/dev/shm") else None
    pem_chave = chave.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(senha.encode()),
    )
    caminhos = []
    try:
        for conteudo in (certificado_pem.encode("ascii"), pem_chave):
            descritor, caminho = tempfile.mkstemp(dir=pasta, suffix=".pem")
            caminhos.append(caminho)
            with os.fdopen(descritor, "wb") as f:
                f.write(conteudo)
        yield caminhos[0], caminhos[1], senha
    finally:
        for caminho in caminhos:
            os.unlink(caminho)


def contexto_tls(certificado_pem: str | None = None, chave=None) -> ssl.SSLContext:
    contexto = ssl.create_default_context(cafile=str(PUBLICO / "raiz.pem"))
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    if certificado_pem:
        with credencial_temporaria(certificado_pem, chave) as (cert, chave_arq, senha):
            contexto.load_cert_chain(cert, chave_arq, password=senha)
    return contexto


class AdaptadorTLS(HTTPAdapter):
    def __init__(self, contexto: ssl.SSLContext):
        self.contexto = contexto
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self.contexto
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self.contexto
        return super().proxy_manager_for(*args, **kwargs)


def sessao_http(contexto: ssl.SSLContext) -> requests.Session:
    sessao = requests.Session()
    sessao.trust_env = False
    sessao.mount("https://", AdaptadorTLS(contexto))
    return sessao


def requisitar(sessao: requests.Session, metodo: str, caminho: str, **kwargs) -> requests.Response:
    try:
        return sessao.request(metodo, URL + caminho, timeout=15, verify=str(PUBLICO / "raiz.pem"), **kwargs)
    except requests.exceptions.SSLError as erro:
        raise Falha(f"conexão TLS recusada: {erro.__context__ or erro}")
    except requests.exceptions.ConnectionError as erro:
        raise Falha(f"não foi possível conectar a {URL}: {erro.__context__ or erro}")


def detalhe(resposta: requests.Response) -> str:
    try:
        return resposta.json().get("detail", resposta.text)
    except ValueError:
        titulo = re.search(r"<title>(.*?)</title>", resposta.text, re.S)
        return titulo.group(1).strip() if titulo else resposta.text.strip()[:120]


def confianca() -> Confianca:
    try:
        return Confianca.carregar(str(PUBLICO))
    except FileNotFoundError:
        raise Falha("certificados da AC não encontrados em /publico (rode 'docker compose exec ac inicializar')")


class Cliente:
    def __init__(self, usuario: str, senha: str | None = None):
        self.usuario = validar_nome(usuario)
        self.pasta = USUARIOS / usuario
        self.arquivo = self.pasta / "cofre.bin"
        self._senha = senha if senha is not None else senha_de(usuario)
        try:
            self.dados = abrir_cofre(self.arquivo.read_bytes(), self._senha, usuario)
        except (FileNotFoundError, SenhaIncorreta):
            registrar_log(usuario, "falha ao abrir o cofre de chaves (arquivo ausente ou senha incorreta)")
            raise Falha("não foi possível abrir as chaves: usuário ou senha inválidos")
        self.chaves = ChavesUsuario.importar(self.dados["chaves"])
        self._sessao = None
        self._cache_pacotes = {}

    @staticmethod
    def criar(usuario: str, senha: str) -> "Cliente":
        validar_nome(usuario)
        pasta = USUARIOS / usuario
        pasta.mkdir(parents=True, exist_ok=True)
        if (pasta / "cofre.bin").exists():
            raise Falha(f"{usuario} já está registrado neste cliente")
        chaves = ChavesUsuario.gerar()
        dados = {"versao": 1, "chaves": chaves.exportar(), "certificado": None,
                 "fixadas": {}, "ids_recebidos": {}, "mensagens": []}
        Cliente._gravar(pasta / "cofre.bin", fechar_cofre(dados, senha, usuario))
        PEDIDOS.mkdir(parents=True, exist_ok=True)
        csr = criar_csr(chaves.certificado, usuario, f"{usuario}@{DOMINIO_EMAIL}")
        (PEDIDOS / f"{usuario}.csr").write_bytes(csr)
        registrar_log(usuario, "chaves geradas e CSR gravado em " + str(PEDIDOS / f"{usuario}.csr"))
        return Cliente(usuario, senha)

    @staticmethod
    def _gravar(destino: Path, conteudo: bytes) -> None:
        temporario = destino.with_suffix(".tmp")
        temporario.write_bytes(conteudo)
        os.chmod(temporario, 0o600)
        temporario.replace(destino)

    def salvar(self) -> None:
        self._gravar(self.arquivo, fechar_cofre(self.dados, self._senha, self.usuario))

    @property
    def certificado_pem(self) -> str:
        if not self.dados.get("certificado"):
            raise Falha(f"{self.usuario} ainda não tem certificado (peça a emissão à AC e rode 'publicar')")
        return self.dados["certificado"]

    def sessao(self) -> requests.Session:
        if self._sessao is None:
            cadeia = self.certificado_pem + (PUBLICO / "intermediaria.pem").read_text()
            self._sessao = sessao_http(contexto_tls(cadeia, self.chaves.certificado))
        return self._sessao

    def chamar(self, metodo: str, caminho: str, **kwargs) -> requests.Response:
        return requisitar(self.sessao(), metodo, caminho, **kwargs)

    def importar_certificado(self) -> None:
        origem = PEDIDOS / f"{self.usuario}.pem"
        if not origem.exists():
            raise Falha(f"certificado ainda não emitido: rode 'docker compose exec ac emitir {self.usuario}'")
        pem = origem.read_text()
        certificado = x509.load_pem_x509_certificate(pem.encode())
        if publica_bruta_ec(certificado.public_key()) != publica_bruta_ec(self.chaves.certificado.public_key()):
            raise Falha("o certificado emitido não corresponde à chave gerada por este cliente")
        try:
            validar_certificado_usuario(certificado, self.usuario, confianca())
        except cripto.CertificadoInvalido as erro:
            raise Falha(f"certificado recebido da AC é inválido: {erro}")
        self.dados["certificado"] = pem
        self.salvar()
        (self.pasta / "certificado.pem").write_text(pem)
        self._sessao = None
        registrar_log(self.usuario, f"certificado importado, serial {certificado.serial_number:X}")

    def publicar(self) -> dict:
        origem = PEDIDOS / f"{self.usuario}.pem"
        if not self.dados.get("certificado") or (origem.exists() and origem.read_text() != self.dados["certificado"]):
            self.importar_certificado()
        publicado = montar_pacote(self.usuario, self.chaves, self.certificado_pem)
        resposta = self.chamar("POST", "/chaves", json=publicado)
        if resposta.status_code != 201:
            raise Falha(f"publicação recusada pelo servidor (HTTP {resposta.status_code}): {detalhe(resposta)}")
        registrar_log(self.usuario, "pacote de chaves publicado")
        return publicado

    def pacote_de(self, nome: str, aceitar_nova: bool = False) -> cripto.PacoteValido:
        validar_nome(nome)
        if nome in self._cache_pacotes:
            return self._cache_pacotes[nome]
        resposta = self.chamar("GET", f"/chaves/{nome}")
        if resposta.status_code == 404:
            raise PacoteInvalido(f"{nome} não publicou chaves")
        if resposta.status_code != 200:
            raise Falha(f"servidor recusou a consulta (HTTP {resposta.status_code}): {detalhe(resposta)}")
        publicado = resposta.json()
        valido, erro = None, None
        try:
            valido = validar_pacote(publicado, nome, confianca())
        except PacoteInvalido as e:
            erro = e
        recebida = valido.impressao if valido else impressao_do_publicado(publicado)
        fixada = self.dados["fixadas"].get(nome)
        if fixada and recebida != fixada:
            registrar_log(self.usuario, f"chave de {nome} alterada: fixada={fixada} recebida={recebida} erro={erro}")
            if not aceitar_nova or valido is None:
                raise ChaveAlterada(nome, fixada, recebida, str(erro) if erro else "")
            self.dados["fixadas"][nome] = recebida
            self.salvar()
        if erro:
            registrar_log(self.usuario, f"pacote de {nome} recusado: {erro}")
            raise erro
        if not fixada:
            self.dados["fixadas"][nome] = recebida
            self.salvar()
            registrar_log(self.usuario, f"chave de {nome} fixada no primeiro uso: {recebida}")
        self._cache_pacotes[nome] = valido
        return valido

    def enviar(self, destinatario: str, texto: str, aceitar_nova: bool = False) -> dict:
        pacote = self.pacote_de(destinatario, aceitar_nova)
        envelope = montar_envelope(self.usuario, destinatario, texto, self.chaves.assinatura, pacote.x25519)
        resposta = self.chamar("POST", "/mensagens", json=envelope)
        if resposta.status_code != 201:
            raise Falha(f"envio recusado pelo servidor (HTTP {resposta.status_code}): {detalhe(resposta)}")
        registrar_log(self.usuario, f"mensagem {envelope['cabecalho']['id']} enviada a {destinatario}")
        return envelope

    def _ja_recebido(self, identificador: str) -> bool:
        return identificador in self.dados["ids_recebidos"]

    def _podar_ids(self) -> None:
        limite = time.time() - cripto.JANELA_PASSADO - 86400
        self.dados["ids_recebidos"] = {i: m for i, m in self.dados["ids_recebidos"].items() if m >= limite}

    def receber(self) -> list[dict]:
        resposta = self.chamar("GET", "/mensagens")
        if resposta.status_code != 200:
            raise Falha(f"servidor recusou a consulta (HTTP {resposta.status_code}): {detalhe(resposta)}")
        self._cache_pacotes.clear()
        resultados = []
        for item in resposta.json()["mensagens"]:
            arquivo, envelope = item["arquivo"], item["envelope"]
            resultado = {"arquivo": arquivo, "remetente": None, "aceita": False}
            try:
                if not isinstance(envelope, dict):
                    raise MensagemRecusada("envelope malformado")
                resultado["remetente"] = (envelope.get("cabecalho") or {}).get("de")
                aberta = abrir_envelope(envelope, self.usuario, self.chaves.troca, self.pacote_de, self._ja_recebido)
                self.dados["ids_recebidos"][aberta.identificador] = aberta.momento
                self.dados["mensagens"].append({"id": aberta.identificador, "de": aberta.remetente,
                                                "momento": aberta.momento, "texto": aberta.texto})
                resultado.update(aceita=True, texto=aberta.texto, momento=aberta.momento)
                registrar_log(self.usuario, f"mensagem {aberta.identificador} de {aberta.remetente} aceita")
            except MensagemRecusada as recusa:
                resultado["motivo"] = recusa.motivo
                registrar_log(self.usuario, f"envelope {arquivo} recusado: {recusa.motivo} | {recusa.detalhe}")
            self.chamar("DELETE", f"/mensagens/{arquivo}")
            resultados.append(resultado)
        self._podar_ids()
        self.salvar()
        return resultados


def publica_bruta_ec(chave) -> bytes:
    return chave.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def quando(momento: int) -> str:
    return datetime.fromtimestamp(momento, timezone.utc).strftime("%d/%m/%Y %H:%M:%S UTC")


def usuario_atual(args) -> str:
    usuario = args.usuario or os.environ.get("USUARIO")
    if not usuario:
        raise Falha("informe o usuário com -u <nome> ou com a variável USUARIO")
    return validar_nome(usuario)


def cmd_registrar(args):
    usuario = validar_nome(args.nome)
    cliente = Cliente.criar(usuario, senha_de(usuario, nova=True))
    tamanho = cliente.arquivo.stat().st_size
    print(f"chaves de {usuario} geradas: P-256 (certificado), Ed25519 (assinatura) e X25519 (troca de chaves)")
    print(f"cofre de chaves cifrado com AES-256-GCM + scrypt: {cliente.arquivo} ({tamanho} bytes)")
    print(f"pedido de certificado gravado em {PEDIDOS / (usuario + '.csr')}")
    print(f"próximo passo: docker compose exec ac emitir {usuario}  e depois  mensageiro -u {usuario} publicar")


def cmd_publicar(args):
    cliente = Cliente(usuario_atual(args))
    publicado = cliente.publicar()
    p = publicado["pacote"]
    impressao = cripto.impressao_digital(b64d(p["ed25519"]), b64d(p["x25519"]))
    print(f"pacote de chaves de {cliente.usuario} publicado no servidor")
    print(f"impressão digital: {formatar_impressao(impressao)}")


def cmd_diretorio(args):
    cliente = Cliente(usuario_atual(args))
    resposta = cliente.chamar("GET", "/chaves")
    if resposta.status_code != 200:
        raise Falha(f"HTTP {resposta.status_code}: {detalhe(resposta)}")
    usuarios = resposta.json()["usuarios"]
    print(f"diretório do servidor ({len(usuarios)} usuário(s)):")
    for nome in usuarios:
        publicado = cliente.chamar("GET", f"/chaves/{nome}").json()
        try:
            valido = validar_pacote(publicado, nome, confianca())
            estado = f"válido  serial {valido.certificado.serial_number:X}"
            impressao = valido.impressao
        except PacoteInvalido as erro:
            estado, impressao = f"INVÁLIDO ({erro})", impressao_do_publicado(publicado)
        fixada = cliente.dados["fixadas"].get(nome)
        marca = "" if not fixada else (" [fixada]" if fixada == impressao else " [DIFERENTE DA FIXADA]")
        print(f"  {nome:<8} {formatar_impressao(impressao)}  {estado}{marca}")


def cmd_enviar(args):
    cliente = Cliente(usuario_atual(args))
    try:
        envelope = cliente.enviar(args.destinatario, args.texto, args.aceitar_nova_chave)
    except ChaveAlterada as alerta:
        print(f"!!! {alerta}")
        print(f"    impressão fixada:  {formatar_impressao(alerta.fixada)}")
        print(f"    impressão recebida: {formatar_impressao(alerta.recebida) if alerta.recebida else '(ilegível)'}")
        print("    envio interrompido; confirme a troca com o destinatário por outro canal e use --aceitar-nova-chave")
        return 2
    except PacoteInvalido as erro:
        raise Falha(f"pacote de {args.destinatario} recusado: {erro}")
    c = envelope["cabecalho"]
    print(f"mensagem {b64d(c['id']).hex()} enviada a {args.destinatario} "
          f"({len(b64d(envelope['cifrado']))} bytes cifrados, assinatura Ed25519 anexada)")
    return 0


def cmd_receber(args):
    cliente = Cliente(usuario_atual(args))
    resultados = cliente.receber()
    if not resultados:
        print("nenhuma mensagem pendente")
    for r in resultados:
        if r["aceita"]:
            print(f"[ok] de {r['remetente']} em {quando(r['momento'])}: {r['texto']}")
        else:
            print(f"[recusada] envelope {r['arquivo']} (remetente declarado: {r['remetente']}): {r['motivo']}")
    return 0


def cmd_historico(args):
    cliente = Cliente(usuario_atual(args))
    mensagens = cliente.dados["mensagens"]
    if not mensagens:
        print("nenhuma mensagem guardada")
    for m in mensagens:
        print(f"{quando(m['momento'])}  {m['de']}: {m['texto']}")


def cmd_impressao(args):
    cliente = Cliente(usuario_atual(args))
    impressao = cripto.impressao_digital(publica_bruta(cliente.chaves.assinatura.public_key()),
                                         publica_bruta(cliente.chaves.troca.public_key()))
    print(f"{cliente.usuario}: {formatar_impressao(impressao)}")


def cmd_curl(args):
    base = ["curl", "-sS", "--noproxy", "*", "--cacert", str(PUBLICO / "raiz.pem"), "--tlsv1.3",
            "-w", "\nHTTP %{http_code}\n"]
    if args.sem_certificado:
        return subprocess.call(base + [URL + args.caminho])
    cliente = Cliente(usuario_atual(args))
    with credencial_temporaria(cliente.certificado_pem, cliente.chaves.certificado) as (cert, chave, senha):
        return subprocess.call(base + ["--cert", cert, "--key", chave, "--pass", senha, URL + args.caminho])


def cmd_sondar(args):
    host = URL.split("://", 1)[1].split("/", 1)[0]
    nome, porta = host.rsplit(":", 1)
    contexto = contexto_tls()
    try:
        with socket.create_connection((nome, int(porta)), timeout=5) as bruto:
            with contexto.wrap_socket(bruto, server_hostname=nome) as tls:
                print(f"handshake com {nome}:{porta} concluído: {tls.version()}, {tls.cipher()[0]}")
                return 0
    except (OSError, ssl.SSLError) as erro:
        print(f"proxy indisponível: {erro}")
        return 1


def cmd_atacar(args):
    import ataques
    return ataques.executar(args.cenario)


def principal(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mensageiro", description="Mensageiro Seguro — cliente de linha de comando")
    parser.add_argument("-u", "--usuario", help="usuário que executa o comando (padrão: variável USUARIO)")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("registrar", help="gera as chaves do usuário e o pedido de certificado")
    p.add_argument("nome")
    p.set_defaults(func=cmd_registrar)

    sub.add_parser("publicar", help="importa o certificado emitido e publica o pacote de chaves").set_defaults(func=cmd_publicar)
    sub.add_parser("diretorio", help="lista as chaves publicadas no servidor").set_defaults(func=cmd_diretorio)

    p = sub.add_parser("enviar", help="envia uma mensagem cifrada de ponta a ponta")
    p.add_argument("destinatario")
    p.add_argument("texto")
    p.add_argument("--aceitar-nova-chave", action="store_true")
    p.set_defaults(func=cmd_enviar)

    sub.add_parser("receber", help="baixa, verifica e decifra as mensagens pendentes").set_defaults(func=cmd_receber)
    sub.add_parser("historico", help="mostra as mensagens já recebidas").set_defaults(func=cmd_historico)
    sub.add_parser("impressao", help="mostra a impressão digital das próprias chaves").set_defaults(func=cmd_impressao)

    p = sub.add_parser("curl", help="faz uma requisição com curl usando o certificado do usuário")
    p.add_argument("caminho", nargs="?", default="/eu")
    p.add_argument("--sem-certificado", action="store_true")
    p.set_defaults(func=cmd_curl)

    sub.add_parser("sondar", help="confere se o proxy aceita conexões TLS").set_defaults(func=cmd_sondar)

    p = sub.add_parser("atacar", help="executa um cenário de ataque da Eva")
    p.add_argument("cenario")
    p.set_defaults(func=cmd_atacar)

    args = parser.parse_args(argv)
    try:
        return args.func(args) or 0
    except Falha as erro:
        print(f"erro: {erro}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(principal())
