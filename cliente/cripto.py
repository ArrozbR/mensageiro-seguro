import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLO = "mensageiro-v1"
VERSAO = 1

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
TAMANHO_SAL = 16
TAMANHO_NONCE = 12
TAMANHO_CHAVE = 32
TAMANHO_ID = 16

JANELA_FUTURO = 5 * 60
JANELA_PASSADO = 7 * 24 * 60 * 60

DOMINIO_ASSINATURA_ENVELOPE = b"mensageiro-v1/envelope"
DOMINIO_IMPRESSAO = b"mensageiro-v1/impressao"


class ErroCripto(Exception):
    pass


class SenhaIncorreta(ErroCripto):
    pass


class CertificadoInvalido(ErroCripto):
    pass


class PacoteInvalido(ErroCripto):
    pass


class ChaveAlterada(PacoteInvalido):
    def __init__(self, usuario: str, fixada: str, recebida: str, motivo: str = ""):
        texto = f"ALERTA: as chaves de {usuario} mudaram desde o primeiro contato"
        super().__init__(texto + (f" ({motivo})" if motivo else ""))
        self.usuario = usuario
        self.fixada = fixada
        self.recebida = recebida
        self.motivo = motivo


class MensagemRecusada(ErroCripto):
    def __init__(self, motivo: str, detalhe: str = ""):
        super().__init__(motivo)
        self.motivo = motivo
        self.detalhe = detalhe


def b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def b64d(texto: str) -> bytes:
    return base64.b64decode(texto, validate=True)


def canonico(objeto) -> bytes:
    return json.dumps(objeto, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def agora_utc() -> datetime:
    return datetime.now(timezone.utc)


def derivar_chave_da_senha(senha: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=TAMANHO_CHAVE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(senha.encode("utf-8"))


def fechar_cofre(conteudo: dict, senha: str, usuario: str) -> bytes:
    sal = os.urandom(TAMANHO_SAL)
    nonce = os.urandom(TAMANHO_NONCE)
    chave = derivar_chave_da_senha(senha, sal)
    cifrado = AESGCM(chave).encrypt(nonce, canonico(conteudo), usuario.encode("utf-8"))
    return sal + nonce + cifrado


def abrir_cofre(blob: bytes, senha: str, usuario: str) -> dict:
    if len(blob) < TAMANHO_SAL + TAMANHO_NONCE + 16:
        raise SenhaIncorreta()
    sal, nonce, cifrado = blob[:TAMANHO_SAL], blob[TAMANHO_SAL:TAMANHO_SAL + TAMANHO_NONCE], blob[TAMANHO_SAL + TAMANHO_NONCE:]
    chave = derivar_chave_da_senha(senha, sal)
    try:
        return json.loads(AESGCM(chave).decrypt(nonce, cifrado, usuario.encode("utf-8")))
    except InvalidTag:
        raise SenhaIncorreta()


@dataclass
class ChavesUsuario:
    certificado: ec.EllipticCurvePrivateKey
    assinatura: Ed25519PrivateKey
    troca: X25519PrivateKey

    @classmethod
    def gerar(cls) -> "ChavesUsuario":
        return cls(ec.generate_private_key(ec.SECP256R1()), Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    def exportar(self) -> dict:
        bruto = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        return {
            "certificado": self.certificado.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ).decode("ascii"),
            "ed25519": b64e(self.assinatura.private_bytes(*bruto)),
            "x25519": b64e(self.troca.private_bytes(*bruto)),
        }

    @classmethod
    def importar(cls, dados: dict) -> "ChavesUsuario":
        return cls(
            serialization.load_pem_private_key(dados["certificado"].encode("ascii"), password=None),
            Ed25519PrivateKey.from_private_bytes(b64d(dados["ed25519"])),
            X25519PrivateKey.from_private_bytes(b64d(dados["x25519"])),
        )


def publica_bruta(chave) -> bytes:
    return chave.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def criar_csr(chave: ec.EllipticCurvePrivateKey, usuario: str, email: str) -> bytes:
    pedido = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rede Cerrado Saude"),
            x509.NameAttribute(NameOID.COMMON_NAME, usuario),
        ]))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .sign(chave, hashes.SHA256())
    )
    return pedido.public_bytes(serialization.Encoding.PEM)


def nome_comum(certificado: x509.Certificate) -> str:
    atributos = certificado.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return atributos[0].value if atributos else ""


@dataclass
class Confianca:
    raiz: x509.Certificate
    intermediaria: x509.Certificate
    lcr_raiz: x509.CertificateRevocationList
    lcr_intermediaria: x509.CertificateRevocationList

    @classmethod
    def carregar(cls, pasta: str) -> "Confianca":
        def ler(nome):
            with open(os.path.join(pasta, nome), "rb") as f:
                return f.read()
        return cls(
            x509.load_pem_x509_certificate(ler("raiz.pem")),
            x509.load_pem_x509_certificate(ler("intermediaria.pem")),
            x509.load_pem_x509_crl(ler("lcr-raiz.pem")),
            x509.load_pem_x509_crl(ler("lcr-intermediaria.pem")),
        )


def _dentro_da_validade(certificado: x509.Certificate, momento: datetime, papel: str) -> None:
    if momento < certificado.not_valid_before_utc:
        raise CertificadoInvalido(f"certificado {papel} ainda não é válido")
    if momento > certificado.not_valid_after_utc:
        raise CertificadoInvalido(f"certificado {papel} expirado")


def _e_ac(certificado: x509.Certificate) -> bool:
    try:
        return certificado.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _conferir_lcr(lcr: x509.CertificateRevocationList, emissor: x509.Certificate, certificado: x509.Certificate,
                  momento: datetime, papel: str) -> None:
    if lcr.issuer != emissor.subject or not lcr.is_signature_valid(emissor.public_key()):
        raise CertificadoInvalido(f"LCR que cobre o certificado {papel} não é autêntica")
    if lcr.next_update_utc is not None and momento > lcr.next_update_utc:
        raise CertificadoInvalido(f"LCR que cobre o certificado {papel} está vencida")
    if lcr.get_revoked_certificate_by_serial_number(certificado.serial_number) is not None:
        raise CertificadoInvalido(f"certificado {papel} revogado")


def validar_certificado_usuario(certificado: x509.Certificate, usuario: str, confianca: Confianca,
                                momento: datetime | None = None) -> None:
    momento = momento or agora_utc()
    raiz, inter = confianca.raiz, confianca.intermediaria
    try:
        raiz.verify_directly_issued_by(raiz)
        inter.verify_directly_issued_by(raiz)
    except (ValueError, TypeError, InvalidSignature):
        raise CertificadoInvalido("cadeia da AC do projeto inconsistente")
    try:
        certificado.verify_directly_issued_by(inter)
    except (ValueError, TypeError, InvalidSignature):
        raise CertificadoInvalido("certificado não foi emitido pela AC intermediária do projeto")
    if not _e_ac(raiz) or not _e_ac(inter):
        raise CertificadoInvalido("cadeia da AC do projeto inconsistente")
    if _e_ac(certificado):
        raise CertificadoInvalido("certificado de usuário não pode ser de AC")
    for c, papel in ((raiz, "da AC raiz"), (inter, "da AC intermediária"), (certificado, f"de {usuario}")):
        _dentro_da_validade(c, momento, papel)
    try:
        usos = certificado.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        usos = []
    if ExtendedKeyUsageOID.CLIENT_AUTH not in usos:
        raise CertificadoInvalido("certificado sem uso clientAuth")
    if nome_comum(certificado) != usuario:
        raise CertificadoInvalido(f"certificado pertence a {nome_comum(certificado)!r}, não a {usuario!r}")
    _conferir_lcr(confianca.lcr_raiz, raiz, inter, momento, "da AC intermediária")
    _conferir_lcr(confianca.lcr_intermediaria, inter, certificado, momento, f"de {usuario}")


def impressao_digital(ed25519_pub: bytes, x25519_pub: bytes) -> str:
    return hashlib.sha256(DOMINIO_IMPRESSAO + ed25519_pub + x25519_pub).hexdigest()


def impressao_do_publicado(publicado: dict) -> str:
    try:
        pacote = publicado["pacote"]
        return impressao_digital(b64d(pacote["ed25519"]), b64d(pacote["x25519"]))
    except (KeyError, TypeError, ValueError):
        return ""


def formatar_impressao(impressao: str) -> str:
    return " ".join(impressao[i:i + 4] for i in range(0, 32, 4)).upper()


def montar_pacote(usuario: str, chaves: ChavesUsuario, certificado_pem: str, momento: int | None = None) -> dict:
    pacote = {
        "id": usuario,
        "ed25519": b64e(publica_bruta(chaves.assinatura.public_key())),
        "x25519": b64e(publica_bruta(chaves.troca.public_key())),
        "certificado": certificado_pem,
        "publicado_em": int(momento if momento is not None else time.time()),
    }
    dados = canonico(pacote)
    return {
        "pacote": pacote,
        "assinatura": b64e(chaves.assinatura.sign(dados)),
        "vinculo": b64e(chaves.certificado.sign(dados, ec.ECDSA(hashes.SHA256()))),
    }


@dataclass
class PacoteValido:
    usuario: str
    ed25519: Ed25519PublicKey
    x25519: X25519PublicKey
    certificado: x509.Certificate
    impressao: str


def validar_pacote(publicado: dict, usuario: str, confianca: Confianca, momento: datetime | None = None) -> PacoteValido:
    try:
        pacote = publicado["pacote"]
        if pacote["id"] != usuario:
            raise PacoteInvalido(f"o pacote é de {pacote['id']!r}, não de {usuario!r}")
        certificado = x509.load_pem_x509_certificate(pacote["certificado"].encode("ascii"))
        ed_bruta, x_bruta = b64d(pacote["ed25519"]), b64d(pacote["x25519"])
        ed_pub = Ed25519PublicKey.from_public_bytes(ed_bruta)
        x_pub = X25519PublicKey.from_public_bytes(x_bruta)
        assinatura, vinculo = b64d(publicado["assinatura"]), b64d(publicado["vinculo"])
    except PacoteInvalido:
        raise
    except (KeyError, TypeError, ValueError, AttributeError):
        raise PacoteInvalido("pacote de chaves malformado")
    try:
        validar_certificado_usuario(certificado, usuario, confianca, momento)
    except CertificadoInvalido as erro:
        raise PacoteInvalido(str(erro))
    dados = canonico(pacote)
    chave_cert = certificado.public_key()
    if not isinstance(chave_cert, ec.EllipticCurvePublicKey):
        raise PacoteInvalido("chave do certificado não é ECDSA")
    try:
        chave_cert.verify(vinculo, dados, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise PacoteInvalido("chaves não estão vinculadas ao certificado")
    try:
        ed_pub.verify(assinatura, dados)
    except InvalidSignature:
        raise PacoteInvalido("assinatura Ed25519 do pacote inválida")
    return PacoteValido(usuario, ed_pub, x_pub, certificado, impressao_digital(ed_bruta, x_bruta))


def info_hkdf(remetente: str, destinatario: str) -> bytes:
    return f"{PROTOCOLO}|{remetente}|{destinatario}".encode("utf-8")


def derivar_chave_mensagem(segredo: bytes, sal: bytes, remetente: str, destinatario: str) -> bytearray:
    return bytearray(HKDF(algorithm=hashes.SHA256(), length=TAMANHO_CHAVE, salt=sal,
                          info=info_hkdf(remetente, destinatario)).derive(segredo))


def apagar(*buffers: bytearray) -> None:
    for b in buffers:
        for i in range(len(b)):
            b[i] = 0


def dados_assinados(cabecalho_serializado: bytes, nonce: bytes, cifrado: bytes) -> bytes:
    return (DOMINIO_ASSINATURA_ENVELOPE + len(cabecalho_serializado).to_bytes(4, "big")
            + cabecalho_serializado + nonce + cifrado)


def montar_envelope(remetente: str, destinatario: str, texto: str, chave_assinatura: Ed25519PrivateKey,
                    x25519_destinatario: X25519PublicKey, momento: int | None = None,
                    identificador: bytes | None = None) -> dict:
    efemera = X25519PrivateKey.generate()
    segredo = bytearray(efemera.exchange(x25519_destinatario))
    sal = os.urandom(TAMANHO_SAL)
    chave = derivar_chave_mensagem(bytes(segredo), sal, remetente, destinatario)
    cabecalho = {
        "versao": VERSAO,
        "de": remetente,
        "para": destinatario,
        "id": b64e(identificador or os.urandom(TAMANHO_ID)),
        "momento": int(momento if momento is not None else time.time()),
        "efemera_pub": b64e(publica_bruta(efemera.public_key())),
        "sal": b64e(sal),
    }
    aad = canonico(cabecalho)
    nonce = os.urandom(TAMANHO_NONCE)
    cifrado = AESGCM(bytes(chave)).encrypt(nonce, texto.encode("utf-8"), aad)
    apagar(chave, segredo)
    del efemera
    assinatura = chave_assinatura.sign(dados_assinados(aad, nonce, cifrado))
    return {"cabecalho": cabecalho, "nonce": b64e(nonce), "cifrado": b64e(cifrado), "assinatura": b64e(assinatura)}


@dataclass
class MensagemAberta:
    identificador: str
    remetente: str
    momento: int
    texto: str


def abrir_envelope(envelope: dict, usuario: str, chave_troca: X25519PrivateKey, obter_remetente,
                   ja_recebido, momento_atual: int | None = None) -> MensagemAberta:
    try:
        cabecalho = envelope["cabecalho"]
        remetente = cabecalho["de"]
        destinatario = cabecalho["para"]
        identificador = cabecalho["id"]
        momento = int(cabecalho["momento"])
        efemera_pub = X25519PublicKey.from_public_bytes(b64d(cabecalho["efemera_pub"]))
        sal = b64d(cabecalho["sal"])
        nonce = b64d(envelope["nonce"])
        cifrado = b64d(envelope["cifrado"])
        assinatura = b64d(envelope["assinatura"])
        aad = canonico(cabecalho)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise MensagemRecusada("envelope malformado")
    if cabecalho.get("versao") != VERSAO:
        raise MensagemRecusada("versão de protocolo desconhecida")

    if destinatario != usuario:
        raise MensagemRecusada("destinatário não confere", f"cabeçalho endereçado a {destinatario!r}")

    try:
        pacote = obter_remetente(remetente)
    except ErroCripto as erro:
        raise MensagemRecusada("remetente não confiável", str(erro))

    try:
        pacote.ed25519.verify(assinatura, dados_assinados(aad, nonce, cifrado))
    except InvalidSignature:
        raise MensagemRecusada("assinatura inválida", f"assinatura não confere com a chave publicada de {remetente}")

    agora = int(momento_atual if momento_atual is not None else time.time())
    if momento > agora + JANELA_FUTURO or momento < agora - JANELA_PASSADO:
        raise MensagemRecusada("mensagem fora da janela de tempo", f"momento={momento}, agora={agora}")

    if ja_recebido(identificador):
        raise MensagemRecusada("mensagem repetida", f"id {identificador} já foi recebido")

    segredo = bytearray(chave_troca.exchange(efemera_pub))
    chave = derivar_chave_mensagem(bytes(segredo), sal, remetente, destinatario)
    try:
        texto = AESGCM(bytes(chave)).decrypt(nonce, cifrado, aad).decode("utf-8")
    except InvalidTag:
        raise MensagemRecusada("falha na decifragem: conteúdo adulterado")
    finally:
        apagar(chave, segredo)
    return MensagemAberta(identificador, remetente, momento, texto)
