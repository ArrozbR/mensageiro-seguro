#!/usr/bin/env bash
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"

DC="${DC:-docker compose}"
aprovados=0
reprovados=0

secao() { printf '\n== %s\n' "$1"; }

ok() {
    printf 'OK      %s\n' "$1"
    aprovados=$((aprovados + 1))
}

falhou() {
    printf 'FALHOU  %s\n' "$1"
    [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -n 8 | sed 's/^/        | /'
    reprovados=$((reprovados + 1))
}

espera_sucesso() {
    local desc="$1"; shift
    local saida
    if saida="$("$@" 2>&1)"; then ok "$desc"; else falhou "$desc" "$saida"; fi
}

espera_falha() {
    local desc="$1"; shift
    local saida
    if saida="$("$@" 2>&1)"; then falhou "$desc (deveria ter falhado)" "$saida"; else ok "$desc"; fi
}

espera_texto() {
    local desc="$1" padrao="$2"; shift 2
    local saida
    saida="$("$@" 2>&1)"
    if printf '%s' "$saida" | grep -Eq -- "$padrao"; then ok "$desc"; else falhou "$desc" "$saida"; fi
}

ac() { $DC exec -T ac "$@"; }
em() { local servico="$1"; shift; $DC exec -T "$servico" sh -c "$*"; }
cli() { local usuario="$1"; shift; $DC exec -T cliente mensageiro -u "$usuario" "$@"; }
mensageiro() { $DC exec -T cliente mensageiro "$@"; }

aleatorio() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }

aguardar_proxy() {
    for _ in $(seq 1 30); do
        mensageiro sondar >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

secao "Preparação"
if [ ! -f .env ]; then
    {
        echo "MATRICULA=2024.1.0028.0229-4"
        echo "SENHA_AC_RAIZ=$(aleatorio)"
        echo "SENHA_AC_INTERMEDIARIA=$(aleatorio)"
        echo "SENHA_CHAVE_SERVIDOR=$(aleatorio)"
        echo "TOKEN_PROXY=$(aleatorio)$(aleatorio)"
        echo "SENHA_ALICE=$(aleatorio)"
        echo "SENHA_BRUNO=$(aleatorio)"
        echo "SENHA_EVA=$(aleatorio)"
    } > .env
    echo "arquivo .env criado com senhas aleatórias"
fi
$DC up -d --build >/dev/null 2>&1 || { echo "não foi possível subir os contêineres"; exit 1; }
for _ in $(seq 1 20); do
    [ "$($DC ps --status running --services | tr -d '\r' | sort | tr '\n' ' ')" = "ac cliente proxy servidor " ] && break
    sleep 1
done

secao "Etapa 1 — Ambiente Docker"
espera_texto "os quatro serviços estão em execução" "^ac cliente proxy servidor $" \
    sh -c "$DC ps --status running --services | tr -d '\r' | sort | tr '\n' ' '"
espera_texto "o servidor responde pelo nome na rede interna" '"status":"ok"' \
    em cliente 'curl -s --max-time 3 http://servidor:8000/saude'
espera_falha "o servidor não publica porta no hospedeiro" sh -c "$DC port servidor 8000 2>/dev/null | grep -Eq ':[1-9][0-9]*$'"
espera_texto "o servidor recusa cabeçalhos forjados sem passar pelo proxy" "^403$" \
    em cliente 'curl -s -o /dev/null -w "%{http_code}" -H "X-SSL-Client-Verify: SUCCESS" -H "X-SSL-Client-DN: CN=bruno" http://servidor:8000/mensagens'

secao "Recriação do estado"
espera_sucesso "estado da AC apagado" ac zerar
espera_sucesso "dados do servidor e dos usuários apagados" \
    em cliente 'rm -rf /servidor-invadido/chaves /servidor-invadido/caixas /usuarios/alice/* /usuarios/bruno/* /usuarios/eva/*'

secao "Etapa 2 — Infraestrutura de chaves públicas"
espera_sucesso "AC raiz criada" ac criar_raiz
espera_sucesso "AC intermediária criada pela raiz" ac criar_intermediaria
espera_sucesso "certificado do servidor emitido pela intermediária" ac emitir_servidor
espera_texto "raiz: CA:TRUE e keyCertSign/cRLSign críticos" "CA:TRUE" \
    ac sh -c 'openssl x509 -in /ac/publico/raiz.pem -noout -ext basicConstraints,keyUsage | tr "\n" " " | grep "critical.*CA:TRUE.*critical.*Certificate Sign, CRL Sign"'
espera_texto "intermediária: pathlen:0" "pathlen:0" \
    ac openssl x509 -in /ac/publico/intermediaria.pem -noout -ext basicConstraints
espera_texto "cadeia do servidor confere" ": OK$" \
    ac openssl verify -CAfile /ac/publico/raiz.pem -untrusted /ac/publico/intermediaria.pem /ac/proxy/servidor.pem
espera_texto "servidor: SAN mensageiro.lab e serverAuth" "DNS:mensageiro.lab.*Server Authentication|Server Authentication.*DNS:mensageiro.lab" \
    ac sh -c 'openssl x509 -in /ac/proxy/servidor.pem -noout -ext subjectAltName,extendedKeyUsage | tr "\n" " "'

ac sh -c 'cd /tmp && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -subj "/CN=mallory" -addext "basicConstraints=critical,CA:TRUE" -out /ac/pedidos/mallory.csr 2>/dev/null; rm -f k.pem'
espera_texto "CSR que pede CA:TRUE é recusado" "CA:TRUE" ac emitir mallory
ac sh -c 'cd /tmp && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -subj "/CN=trudy" -out /tmp/trudy.csr 2>/dev/null; rm -f k.pem'
$DC exec -T ac python3 - /tmp/trudy.csr /ac/pedidos/xrudy.csr <<'PY'
import base64, sys
linhas = open(sys.argv[1]).read().splitlines()
der = bytearray(base64.b64decode("".join(l for l in linhas if not l.startswith("-----"))))
der[der.index(b"trudy")] = ord("x")
corpo = base64.encodebytes(bytes(der)).decode()
open(sys.argv[2], "w").write("-----BEGIN CERTIFICATE REQUEST-----\n" + corpo + "-----END CERTIFICATE REQUEST-----\n")
PY
espera_texto "CSR adulterado é recusado (prova de posse)" "prova de posse" ac emitir xrudy
ac sh -c 'rm -f /ac/pedidos/mallory.csr /ac/pedidos/xrudy.csr /tmp/trudy.csr'

secao "Etapa 3 — HTTPS com TLS 1.3 e mTLS"
if aguardar_proxy; then ok "proxy recarregou os novos certificados"; else falhou "proxy recarregou os novos certificados"; fi
espera_texto "handshake em TLS 1.3 com cadeia de três níveis" "depth=2.*TLSv1.3|TLSv1.3.*depth=2" \
    em cliente 'openssl s_client -connect mensageiro.lab:8443 -servername mensageiro.lab -CAfile /publico/raiz.pem </dev/null 2>&1 | tr "\n" " "'
espera_texto "TLS 1.2 é recusado pelo proxy" "alert protocol version" \
    em cliente 'openssl s_client -tls1_2 -connect mensageiro.lab:8443 -servername mensageiro.lab -CAfile /publico/raiz.pem </dev/null 2>&1'
espera_texto "requisição sem certificado de cliente é recusada (HTTP 400)" "HTTP 400" mensageiro curl --sem-certificado /chaves

secao "Etapa 4 — Chaves dos usuários"
for u in alice bruno eva; do
    espera_sucesso "$u registrado (chaves geradas e CSR enviado)" mensageiro registrar "$u"
    espera_sucesso "certificado de $u emitido pela AC" ac emitir "$u"
    espera_sucesso "pacote de chaves de $u publicado" cli "$u" publicar
done
espera_texto "certificado de alice: clientAuth e e-mail no SAN" "alice@cerradosaude.lab.*Client Authentication|Client Authentication.*alice@cerradosaude.lab" \
    ac sh -c 'openssl x509 -in /ac/pedidos/alice.pem -noout -ext subjectAltName,extendedKeyUsage | tr "\n" " "'
espera_texto "cadeia do certificado de bruno confere" ": OK$" \
    ac openssl verify -CAfile /ac/publico/raiz.pem -untrusted /ac/publico/intermediaria.pem /ac/pedidos/bruno.pem
espera_texto "requisição com o certificado de alice é aceita" "HTTP 200" cli alice curl /eu
espera_falha "o arquivo de chaves não contém trecho legível" \
    em cliente 'grep -a -q -E "PRIVATE|BEGIN|ed25519|x25519|alice" /usuarios/alice/cofre.bin'
espera_texto "senha incorreta é recusada" "usuário ou senha inválidos" \
    $DC exec -T -e SENHA_ALICE=senha-errada cliente mensageiro -u alice diretorio
espera_texto "o diretório lista alice e bruno" "alice.*válido.*bruno.*válido" \
    sh -c "$DC exec -T cliente mensageiro -u alice diretorio | tr '\n' ' '"

secao "Etapas 5 e 6 — Mensagens cifradas de ponta a ponta"
espera_texto "alice envia a bruno" "enviada a bruno" cli alice enviar bruno "Laudo 1001: hemoglobina 13,5 g/dL"
espera_falha "o envelope guardado no servidor não contém o texto" em servidor 'grep -r -q "hemoglobina" /dados'
espera_texto "bruno recebe e lê a mensagem de alice" "\[ok\] de alice .*hemoglobina 13,5" cli bruno receber
espera_texto "bruno responde a alice" "enviada a alice" cli bruno enviar alice "Recebido, obrigado."
espera_texto "alice recebe a resposta" "\[ok\] de bruno .*Recebido, obrigado" cli alice receber
cli alice enviar bruno "mesmo texto" >/dev/null 2>&1
cli alice enviar bruno "mesmo texto" >/dev/null 2>&1
espera_texto "o mesmo texto produz envelopes completamente diferentes" "^diferentes$" \
    $DC exec -T cliente python3 - <<'PY'
import json, pathlib
envs = [json.loads(p.read_text()) for p in pathlib.Path("/servidor-invadido/caixas/bruno").glob("*.json")]
campos = lambda e: (e["cifrado"], e["nonce"], e["cabecalho"]["efemera_pub"], e["cabecalho"]["sal"], e["assinatura"])
a, b = (campos(e) for e in envs) if len(envs) == 2 else ((0,), (0,))
print("diferentes" if len(envs) == 2 and all(x != y for x, y in zip(a, b)) else f"iguais ou ausentes ({len(envs)})")
PY
espera_texto "bruno lê as duas mensagens" "ok.*mesmo texto.*ok.*mesmo texto" sh -c "$DC exec -T cliente mensageiro -u bruno receber | tr '\n' ' '"

secao "Etapa 7 — Cenários de ataque"
for c in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave; do
    espera_texto "ataque $c bloqueado" "\[ataque $c\] BLOQUEADO" cli eva atacar "$c"
done

secao "Revogação"
serial="$(ac serial eva | tr -d '\r')"
espera_sucesso "certificado de eva ($serial) revogado e nova LCR publicada" ac revogar "$serial"
resultado=""
for _ in $(seq 1 15); do
    resultado="$(cli eva atacar revogado 2>&1)"
    printf '%s' "$resultado" | grep -q "BLOQUEADO" && break
    sleep 1
done
if printf '%s' "$resultado" | grep -q "\[ataque revogado\] BLOQUEADO"; then ok "ataque revogado bloqueado"; else falhou "ataque revogado bloqueado" "$resultado"; fi

secao "Testes unitários de cripto.py"
espera_texto "pytest" "passed" $DC exec -T cliente python -m pytest -q -p no:cacheprovider testes

total=$((aprovados + reprovados))
printf '\nResultado: %d de %d testes aprovados\n' "$aprovados" "$total"
[ "$reprovados" -eq 0 ]
