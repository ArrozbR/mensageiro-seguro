import datetime
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto
from cripto import (
    ChavesUsuario, Confianca, MensagemRecusada, PacoteInvalido, SenhaIncorreta, abrir_cofre, abrir_envelope,
    b64d, b64e, fechar_cofre, montar_envelope, montar_pacote, validar_pacote,
)

AGORA = datetime.datetime.now(datetime.timezone.utc)


def _nome(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _certificado(sujeito, chave_publica, emissor, chave_emissor, ca=False, pathlen=None, eku=None):
    construtor = (
        x509.CertificateBuilder().subject_name(_nome(sujeito)).issuer_name(_nome(emissor))
        .public_key(chave_publica).serial_number(x509.random_serial_number())
        .not_valid_before(AGORA - datetime.timedelta(hours=1)).not_valid_after(AGORA + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
    )
    if eku:
        construtor = construtor.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return construtor.sign(chave_emissor, hashes.SHA256())


def _lcr(emissor, chave_emissor, seriais=()):
    construtor = (
        x509.CertificateRevocationListBuilder().issuer_name(emissor.subject)
        .last_update(AGORA - datetime.timedelta(hours=1)).next_update(AGORA + datetime.timedelta(days=7))
    )
    for serial in seriais:
        construtor = construtor.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(AGORA).build()
        )
    return construtor.sign(chave_emissor, hashes.SHA256())


class PKI:
    def __init__(self):
        self.chave_raiz = ec.generate_private_key(ec.SECP384R1())
        self.raiz = _certificado("Raiz", self.chave_raiz.public_key(), "Raiz", self.chave_raiz, ca=True, pathlen=1)
        self.chave_inter = ec.generate_private_key(ec.SECP256R1())
        self.inter = _certificado("Inter", self.chave_inter.public_key(), "Raiz", self.chave_raiz, ca=True, pathlen=0)
        self.revogados = []

    def emitir(self, usuario, chaves):
        return _certificado(usuario, chaves.certificado.public_key(), "Inter", self.chave_inter,
                            eku=[ExtendedKeyUsageOID.CLIENT_AUTH])

    def confianca(self):
        return Confianca(self.raiz, self.inter, _lcr(self.raiz, self.chave_raiz),
                         _lcr(self.inter, self.chave_inter, self.revogados))


def _pem(certificado):
    from cryptography.hazmat.primitives import serialization
    return certificado.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture(scope="module")
def ambiente():
    pki = PKI()
    usuarios = {}
    for nome in ("alice", "bruno", "eva"):
        chaves = ChavesUsuario.gerar()
        usuarios[nome] = (chaves, pki.emitir(nome, chaves))
    return pki, usuarios


def _remetente(pki, usuarios):
    def obter(nome):
        chaves, cert = usuarios[nome]
        return validar_pacote(montar_pacote(nome, chaves, _pem(cert)), nome, pki.confianca())
    return obter


def _abrir(envelope, ambiente, usuario="bruno", recebidos=()):
    pki, usuarios = ambiente
    return abrir_envelope(envelope, usuario, usuarios[usuario][0].troca, _remetente(pki, usuarios),
                          lambda i: i in recebidos)


def _envelope(ambiente, texto="glicose 92 mg/dL", de="alice", para="bruno", **kw):
    _, usuarios = ambiente
    return montar_envelope(de, para, texto, usuarios[de][0].assinatura, usuarios[para][0].troca.public_key(), **kw)


def test_cofre_abre_com_a_senha_certa():
    dados = {"segredo": "valor"}
    assert abrir_cofre(fechar_cofre(dados, "senha-boa-123", "alice"), "senha-boa-123", "alice") == dados


def test_cofre_recusa_senha_errada_e_usuario_trocado():
    blob = fechar_cofre({"x": 1}, "senha-boa-123", "alice")
    with pytest.raises(SenhaIncorreta):
        abrir_cofre(blob, "senha-ruim", "alice")
    with pytest.raises(SenhaIncorreta):
        abrir_cofre(blob, "senha-boa-123", "bruno")


def test_cofre_nao_tem_trecho_legivel():
    blob = fechar_cofre(ChavesUsuario.gerar().exportar(), "senha-boa-123", "alice")
    assert b"PRIVATE" not in blob and b"ed25519" not in blob and b"alice" not in blob


def test_envelope_ida_e_volta(ambiente):
    aberta = _abrir(_envelope(ambiente), ambiente)
    assert aberta.texto == "glicose 92 mg/dL" and aberta.remetente == "alice"


def test_mesmo_texto_gera_envelopes_diferentes(ambiente):
    a, b = _envelope(ambiente), _envelope(ambiente)
    assert a["cifrado"] != b["cifrado"]
    assert a["cabecalho"]["efemera_pub"] != b["cabecalho"]["efemera_pub"]
    assert a["nonce"] != b["nonce"]


def test_cifrado_alterado_e_recusado(ambiente):
    envelope = _envelope(ambiente)
    cifrado = bytearray(b64d(envelope["cifrado"]))
    cifrado[0] ^= 1
    envelope["cifrado"] = b64e(bytes(cifrado))
    with pytest.raises(MensagemRecusada, match="assinatura inválida"):
        _abrir(envelope, ambiente)


def test_cabecalho_alterado_e_recusado(ambiente):
    envelope = _envelope(ambiente)
    envelope["cabecalho"]["momento"] += 1
    with pytest.raises(MensagemRecusada, match="assinatura inválida"):
        _abrir(envelope, ambiente)


def test_destinatario_errado_e_recusado(ambiente):
    with pytest.raises(MensagemRecusada, match="destinatário não confere"):
        _abrir(_envelope(ambiente, para="eva"), ambiente, usuario="bruno")


def test_eva_nao_decifra_envelope_de_bruno(ambiente):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, usuarios = ambiente
    envelope = _envelope(ambiente)
    c = envelope["cabecalho"]
    segredo = usuarios["eva"][0].troca.exchange(X25519PublicKey.from_public_bytes(b64d(c["efemera_pub"])))
    chave = cripto.derivar_chave_mensagem(segredo, b64d(c["sal"]), "alice", "bruno")
    with pytest.raises(InvalidTag):
        AESGCM(bytes(chave)).decrypt(b64d(envelope["nonce"]), b64d(envelope["cifrado"]), cripto.canonico(c))


def test_repeticao_e_recusada(ambiente):
    envelope = _envelope(ambiente)
    aberta = _abrir(envelope, ambiente)
    with pytest.raises(MensagemRecusada, match="repetida"):
        _abrir(envelope, ambiente, recebidos={aberta.identificador})


def test_mensagem_antiga_e_recusada(ambiente):
    envelope = _envelope(ambiente, momento=int(time.time()) - 8 * 24 * 3600)
    with pytest.raises(MensagemRecusada, match="janela"):
        _abrir(envelope, ambiente)


def test_assinatura_de_outro_remetente_e_recusada(ambiente):
    _, usuarios = ambiente
    envelope = montar_envelope("alice", "bruno", "falso", usuarios["eva"][0].assinatura,
                               usuarios["bruno"][0].troca.public_key())
    with pytest.raises(MensagemRecusada, match="assinatura inválida"):
        _abrir(envelope, ambiente)


def test_gcm_detecta_alteracao_mesmo_com_assinatura_refeita(ambiente):
    _, usuarios = ambiente
    envelope = _envelope(ambiente)
    cifrado = bytearray(b64d(envelope["cifrado"]))
    cifrado[-1] ^= 1
    envelope["cifrado"] = b64e(bytes(cifrado))
    aad = cripto.canonico(envelope["cabecalho"])
    envelope["assinatura"] = b64e(usuarios["alice"][0].assinatura.sign(
        cripto.dados_assinados(aad, b64d(envelope["nonce"]), bytes(cifrado))))
    with pytest.raises(MensagemRecusada, match="decifragem"):
        _abrir(envelope, ambiente)


def test_info_da_hkdf_vincula_remetente_e_destinatario():
    segredo, sal = b"\x01" * 32, b"\x02" * 16
    assert cripto.derivar_chave_mensagem(segredo, sal, "alice", "bruno") != \
        cripto.derivar_chave_mensagem(segredo, sal, "eva", "bruno")


def test_pacote_valido(ambiente):
    pki, usuarios = ambiente
    chaves, cert = usuarios["alice"]
    valido = validar_pacote(montar_pacote("alice", chaves, _pem(cert)), "alice", pki.confianca())
    assert valido.usuario == "alice" and len(valido.impressao) == 64


def test_pacote_com_chave_trocada_e_recusado(ambiente):
    pki, usuarios = ambiente
    chaves, cert = usuarios["bruno"]
    publicado = montar_pacote("bruno", chaves, _pem(cert))
    publicado["pacote"]["x25519"] = b64e(cripto.publica_bruta(usuarios["eva"][0].troca.public_key()))
    with pytest.raises(PacoteInvalido):
        validar_pacote(publicado, "bruno", pki.confianca())


def test_pacote_com_certificado_de_outro_usuario_e_recusado(ambiente):
    pki, usuarios = ambiente
    chaves, cert = usuarios["eva"]
    with pytest.raises(PacoteInvalido, match="pertence"):
        validar_pacote(montar_pacote("bruno", chaves, _pem(cert)), "bruno", pki.confianca())


def test_certificado_de_outra_ac_e_recusado(ambiente):
    pki, usuarios = ambiente
    outra = PKI()
    chaves = usuarios["alice"][0]
    with pytest.raises(PacoteInvalido, match="AC intermediária"):
        validar_pacote(montar_pacote("alice", chaves, _pem(outra.emitir("alice", chaves))), "alice", pki.confianca())


def test_certificado_revogado_e_recusado(ambiente):
    pki, usuarios = ambiente
    chaves, cert = usuarios["eva"]
    pki.revogados.append(cert.serial_number)
    try:
        with pytest.raises(PacoteInvalido, match="revogado"):
            validar_pacote(montar_pacote("eva", chaves, _pem(cert)), "eva", pki.confianca())
    finally:
        pki.revogados.remove(cert.serial_number)
