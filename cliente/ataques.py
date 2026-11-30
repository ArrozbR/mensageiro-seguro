import base64
import datetime
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from cripto import ChaveAlterada, PacoteInvalido, b64d, b64e, formatar_impressao, montar_envelope, montar_pacote
from mensageiro import Cliente, Falha, contexto_tls, detalhe, requisitar, sessao_http

INVADIDO = Path(os.environ.get("MENSAGEIRO_SERVIDOR_INVADIDO", "/servidor-invadido"))
MATRICULA = os.environ.get("MATRICULA", "")

_clientes = {}


def cliente(nome: str) -> Cliente:
    if nome not in _clientes:
        _clientes[nome] = Cliente(nome)
    return _clientes[nome]


def passo(texto: str) -> None:
    print(f"    {texto}")


def relatar(cenario: str, bloqueado: bool, motivo: str) -> bool:
    print(f"[ataque {cenario}] {'BLOQUEADO' if bloqueado else 'FALHOU'} — {motivo}")
    return bloqueado


def arquivo_no_servidor(destinatario: str, envelope: dict) -> Path:
    return INVADIDO / "caixas" / destinatario / f"{b64d(envelope['cabecalho']['id']).hex()}.json"


def ler_json(caminho: Path) -> dict:
    return json.loads(caminho.read_text(encoding="utf-8"))


def gravar_json(caminho: Path, conteudo: dict) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(conteudo, ensure_ascii=False, indent=2), encoding="utf-8")


def resultado_de(resultados: list[dict], caminho: Path) -> dict | None:
    for r in resultados:
        if r["arquivo"] == caminho.stem:
            return r
    return None


def bruno_recebe(caminho: Path) -> dict | None:
    return resultado_de(cliente("bruno").receber(), caminho)


def drenar(*nomes: str) -> None:
    for nome in nomes:
        cliente(nome).receber()


def sem_certificado() -> bool:
    passo("eva conecta-se ao proxy sem apresentar certificado de cliente")
    sessao = sessao_http(contexto_tls())
    try:
        resposta = requisitar(sessao, "GET", "/chaves")
    except Falha as erro:
        return relatar("sem-certificado", True, f"handshake recusado pelo proxy ({erro})")
    if resposta.status_code == 400:
        return relatar("sem-certificado", True, f"conexão recusada pelo proxy: HTTP 400 ({detalhe(resposta)})")
    return relatar("sem-certificado", False, f"o proxy respondeu HTTP {resposta.status_code}")


def _ac_falsa_com_certificado_de(nome: str) -> tuple[str, ec.EllipticCurvePrivateKey]:
    agora = datetime.datetime.now(datetime.timezone.utc)
    chave_ac = ec.generate_private_key(ec.SECP384R1())
    nome_ac = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rede Cerrado Saude"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"AC Intermediaria Mensageiro {MATRICULA}".strip()),
    ])
    certificado_ac = (
        x509.CertificateBuilder().subject_name(nome_ac).issuer_name(nome_ac)
        .public_key(chave_ac.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(agora - datetime.timedelta(minutes=5)).not_valid_after(agora + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(chave_ac, hashes.SHA256())
    )
    chave = ec.generate_private_key(ec.SECP256R1())
    certificado = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome)]))
        .issuer_name(nome_ac).public_key(chave.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(agora - datetime.timedelta(minutes=5)).not_valid_after(agora + datetime.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(f"{nome}@cerradosaude.lab")]), critical=False)
        .sign(chave_ac, hashes.SHA256())
    )
    pem = (certificado.public_bytes(serialization.Encoding.PEM) + certificado_ac.public_bytes(serialization.Encoding.PEM))
    return pem.decode("ascii"), chave


def ac_falsa() -> bool:
    passo("eva cria a própria AC, com nome idêntico ao da intermediária, e emite um certificado com CN=alice")
    cadeia, chave = _ac_falsa_com_certificado_de("alice")
    sessao = sessao_http(contexto_tls(cadeia, chave))
    try:
        resposta = requisitar(sessao, "GET", "/mensagens")
    except Falha as erro:
        return relatar("ac-falsa", True, f"handshake recusado pelo proxy ({erro})")
    if resposta.status_code == 400:
        return relatar("ac-falsa", True, f"conexão recusada pelo proxy: HTTP 400 ({detalhe(resposta)})")
    return relatar("ac-falsa", False, f"o proxy aceitou o certificado falso (HTTP {resposta.status_code})")


def publicar_como_bruno() -> bool:
    eva = cliente("eva")
    passo("eva monta um pacote com id=bruno, com as próprias chaves, e publica usando o próprio certificado")
    publicado = montar_pacote("bruno", eva.chaves, eva.certificado_pem)
    resposta = eva.chamar("POST", "/chaves", json=publicado)
    if resposta.status_code == 403:
        return relatar("publicar-como-bruno", True, f"recusado pelo servidor: HTTP 403 ({detalhe(resposta)})")
    return relatar("publicar-como-bruno", False, f"o servidor respondeu HTTP {resposta.status_code}")


def ler_servidor() -> bool:
    drenar("bruno")
    texto = "Laudo 4471 - paciente Maria S.: hemoglobina glicada 9,8% (alterado)"
    envelope = cliente("alice").enviar("bruno", texto)
    passo(f"alice enviou a bruno: {texto!r}")
    arquivos = [p for p in INVADIDO.rglob("*") if p.is_file()]
    passo(f"eva (servidor invadido) lê {len(arquivos)} arquivo(s) em {INVADIDO}")
    alvos = [texto.encode(), b"hemoglobina", b"Maria", base64.b64encode(texto.encode())[:24]]
    vazou = [str(p) for p in arquivos if any(a in p.read_bytes() for a in alvos)]
    caminho = arquivo_no_servidor("bruno", envelope)
    if caminho.exists():
        guardado = ler_json(caminho)
        passo(f"envelope guardado: cifrado={guardado['cifrado'][:40]}…")
    drenar("bruno")
    if vazou:
        return relatar("ler-servidor", False, f"texto encontrado em {', '.join(vazou)}")
    return relatar("ler-servidor", True, f"nenhum texto legível em {len(arquivos)} arquivo(s) do servidor")


def adulterar() -> bool:
    drenar("bruno")
    alice = cliente("alice")
    motivos = []

    envelope = alice.enviar("bruno", "Resultado: potássio 4,1 mEq/L")
    caminho = arquivo_no_servidor("bruno", envelope)
    guardado = ler_json(caminho)
    cifrado = bytearray(b64d(guardado["cifrado"]))
    cifrado[len(cifrado) // 2] ^= 0x01
    guardado["cifrado"] = b64e(bytes(cifrado))
    gravar_json(caminho, guardado)
    passo(f"eva inverteu 1 bit do cifrado em {caminho.relative_to(INVADIDO)}")
    r1 = bruno_recebe(caminho)
    motivos.append(f"cifrado alterado → {r1['motivo'] if r1 and not r1['aceita'] else 'ACEITO'}")

    envelope = alice.enviar("bruno", "Resultado: sódio 140 mEq/L")
    caminho = arquivo_no_servidor("bruno", envelope)
    guardado = ler_json(caminho)
    guardado["cabecalho"]["momento"] += 1
    gravar_json(caminho, guardado)
    passo(f"eva alterou o campo 'momento' do cabeçalho em {caminho.relative_to(INVADIDO)}")
    r2 = bruno_recebe(caminho)
    motivos.append(f"cabeçalho alterado → {r2['motivo'] if r2 and not r2['aceita'] else 'ACEITO'}")

    bloqueado = all(r and not r["aceita"] for r in (r1, r2))
    return relatar("adulterar", bloqueado, "; ".join(motivos))


def redirecionar() -> bool:
    drenar("bruno", "eva")
    alice = cliente("alice")
    motivos = []

    envelope = alice.enviar("eva", "Consulta remarcada para quinta-feira")
    origem, destino = arquivo_no_servidor("eva", envelope), arquivo_no_servidor("bruno", envelope)
    gravar_json(destino, ler_json(origem))
    origem.unlink()
    passo("eva move para a caixa de bruno um envelope que alice endereçou a eva, sem alterá-lo")
    r1 = bruno_recebe(destino)
    motivos.append(f"envelope movido → {r1['motivo'] if r1 and not r1['aceita'] else 'ACEITO'}")

    envelope = alice.enviar("eva", "Consulta remarcada para sexta-feira")
    origem, destino = arquivo_no_servidor("eva", envelope), arquivo_no_servidor("bruno", envelope)
    guardado = ler_json(origem)
    guardado["cabecalho"]["para"] = "bruno"
    gravar_json(destino, guardado)
    origem.unlink()
    passo("eva troca o campo 'para' de eva para bruno e move o envelope")
    r2 = bruno_recebe(destino)
    motivos.append(f"destinatário trocado → {r2['motivo'] if r2 and not r2['aceita'] else 'ACEITO'}")

    bloqueado = all(r and not r["aceita"] for r in (r1, r2))
    return relatar("redirecionar", bloqueado, "; ".join(motivos))


def repetir() -> bool:
    drenar("bruno")
    envelope = cliente("alice").enviar("bruno", "Prescrição: dipirona 500 mg, 1 caixa")
    caminho = arquivo_no_servidor("bruno", envelope)
    copia = ler_json(caminho)
    passo("eva copia do servidor o envelope legítimo de alice para bruno")
    r1 = bruno_recebe(caminho)
    passo(f"bruno recebe a mensagem original: {'aceita' if r1 and r1['aceita'] else 'recusada'}")
    gravar_json(caminho, copia)
    passo("eva devolve a cópia à caixa de bruno")
    r2 = bruno_recebe(caminho)
    bloqueado = bool(r1 and r1["aceita"] and r2 and not r2["aceita"])
    motivo = r2["motivo"] if r2 and not r2["aceita"] else "a cópia foi aceita novamente"
    return relatar("repetir", bloqueado, motivo if bloqueado else f"{motivo} (original aceita: {bool(r1 and r1['aceita'])})")


def falsificar() -> bool:
    drenar("bruno")
    eva = cliente("eva")
    bruno = eva.pacote_de("bruno")
    envelope = montar_envelope("alice", "bruno", "Bruno, libere o laudo 4471 para o paciente errado.",
                               eva.chaves.assinatura, bruno.x25519)
    passo("eva monta um envelope com remetente alice, cifrado para bruno e assinado com a chave dela")
    resposta = eva.chamar("POST", "/mensagens", json=envelope)
    passo(f"envio pela API: HTTP {resposta.status_code} ({detalhe(resposta)})")
    caminho = arquivo_no_servidor("bruno", envelope)
    gravar_json(caminho, envelope)
    passo("eva injeta o envelope direto na caixa de bruno (servidor invadido)")
    r = bruno_recebe(caminho)
    bloqueado = resposta.status_code == 403 and bool(r and not r["aceita"])
    motivo = r["motivo"] if r and not r["aceita"] else "bruno aceitou a mensagem"
    return relatar("falsificar", bloqueado, f"API recusou (403) e bruno recusou: {motivo}" if bloqueado else motivo)


def trocar_chave() -> bool:
    drenar("bruno")
    alice = cliente("alice")
    alice.enviar("bruno", "Bruno, confirma o recebimento das amostras?")
    passo(f"alice já conversa com bruno; impressão fixada: {formatar_impressao(alice.dados['fixadas']['bruno'])}")
    arquivo = INVADIDO / "chaves" / "bruno.json"
    original = arquivo.read_text(encoding="utf-8")
    eva = cliente("eva")
    falso = montar_pacote("bruno", eva.chaves, eva.certificado_pem)
    falso["recebido_em"] = ler_json(arquivo).get("recebido_em")
    try:
        arquivo.write_text(json.dumps(falso, ensure_ascii=False, indent=2), encoding="utf-8")
        passo("eva substitui no servidor o pacote de bruno por um pacote com as chaves dela")
        nova_alice = Cliente("alice")
        try:
            nova_alice.enviar("bruno", "Segue o resultado do exame da paciente.")
        except ChaveAlterada as alerta:
            passo(f"cliente de alice: {alerta}")
            passo(f"  fixada {formatar_impressao(alerta.fixada)} | recebida {formatar_impressao(alerta.recebida)}")
            return relatar("trocar-chave", True, "alerta de chave alterada no cliente de alice; envio interrompido")
        except PacoteInvalido as erro:
            return relatar("trocar-chave", False, f"pacote recusado, mas sem alerta de troca: {erro}")
        return relatar("trocar-chave", False, "alice enviou a mensagem com as chaves de eva")
    finally:
        arquivo.write_text(original, encoding="utf-8")
        drenar("bruno")


def revogado() -> bool:
    eva = Cliente("eva")
    passo("eva tenta conectar-se com o próprio certificado, revogado pela AC")
    try:
        resposta = eva.chamar("GET", "/eu")
    except Falha as erro:
        return relatar("revogado", True, f"handshake recusado ({erro})")
    if resposta.status_code == 400:
        try:
            cliente("alice").pacote_de("eva")
            extra = ""
        except PacoteInvalido as erro:
            extra = f"; o cliente de alice também recusa o pacote de eva: {erro}"
        return relatar("revogado", True, f"conexão recusada pela LCR: HTTP 400 ({detalhe(resposta)}){extra}")
    return relatar("revogado", False,
                   f"conexão aceita (HTTP {resposta.status_code}); o certificado de eva foi revogado na AC?")


CENARIOS = {
    "sem-certificado": sem_certificado,
    "ac-falsa": ac_falsa,
    "publicar-como-bruno": publicar_como_bruno,
    "ler-servidor": ler_servidor,
    "adulterar": adulterar,
    "redirecionar": redirecionar,
    "repetir": repetir,
    "falsificar": falsificar,
    "trocar-chave": trocar_chave,
    "revogado": revogado,
}


def executar(nome: str) -> int:
    if nome == "todos":
        escolhidos = [c for c in CENARIOS if c != "revogado"]
    elif nome in CENARIOS:
        escolhidos = [nome]
    else:
        print(f"cenário desconhecido: {nome}. Opções: {', '.join(CENARIOS)} ou todos")
        return 1
    if not INVADIDO.exists() and any(c not in ("sem-certificado", "ac-falsa", "revogado", "publicar-como-bruno") for c in escolhidos):
        raise Falha(f"volume do servidor não montado em {INVADIDO}")
    falhas = 0
    for c in escolhidos:
        print(f"--- cenário {c}")
        try:
            if not CENARIOS[c]():
                falhas += 1
        except Falha as erro:
            relatar(c, False, f"erro inesperado: {erro}")
            falhas += 1
    return 1 if falhas else 0
