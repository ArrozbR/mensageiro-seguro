set -eu

AC_DADOS="${AC_DADOS:-/ac/dados}"
AC_PUBLICO="${AC_PUBLICO:-/ac/publico}"
AC_PEDIDOS="${AC_PEDIDOS:-/ac/pedidos}"
AC_PROXY="${AC_PROXY:-/ac/proxy}"
AC_CONF="${AC_CONF:-/ac/openssl}"
MATRICULA="${MATRICULA:-0000.0.0000.0000-0}"
DOMINIO_EMAIL="${DOMINIO_EMAIL:-cerradosaude.lab}"
EMAIL_USUARIO="${EMAIL_USUARIO:-ac@$DOMINIO_EMAIL}"
export AC_DADOS AC_PUBLICO AC_PEDIDOS AC_PROXY AC_CONF MATRICULA DOMINIO_EMAIL EMAIL_USUARIO

RAIZ="$AC_DADOS/raiz"
INTER="$AC_DADOS/intermediaria"

falhar() {
    echo "[ac] ERRO: $*" >&2
    exit 1
}

exigir_senha() {
    eval "valor=\${$1:-}"
    [ -n "$valor" ] || falhar "variável $1 não definida (confira o arquivo .env)"
}

preparar_base() {
    mkdir -p "$1/emitidos"
    chmod 700 "$1"
    : > "$1/index.txt"
    echo "unique_subject = no" > "$1/index.txt.attr"
    openssl rand -hex 16 | tr 'a-f' 'A-F' | sed 's/^./1/' > "$1/serial"
    echo 1000 > "$1/crlnumber"
}

publicar_lcr() {
    cat "$AC_PUBLICO/lcr-raiz.pem" "$AC_PUBLICO/lcr-intermediaria.pem" > "$AC_PUBLICO/lcr.pem.tmp"
    mv "$AC_PUBLICO/lcr.pem.tmp" "$AC_PUBLICO/lcr.pem"
}

validar_csr() {
    resultado="$(openssl req -in "$1" -noout -verify 2>&1 || true)"
    case "$resultado" in
        *"verify OK"*) ;;
        *) falhar "CSR recusado: a assinatura não confere (falha na prova de posse)" ;;
    esac
    if openssl req -in "$1" -noout -text | grep -q "CA:TRUE"; then
        falhar "CSR recusado: o pedido solicita CA:TRUE"
    fi
}

emitir_pela_intermediaria() {
    csr="$1"; extensao="$2"; dias="$3"; sujeito="$4"; saida="$5"
    [ -f "$INTER/cert.pem" ] || falhar "AC intermediária ainda não foi criada"
    exigir_senha SENHA_AC_INTERMEDIARIA
    validar_csr "$csr"
    openssl ca -config "$AC_CONF/intermediaria.cnf" -batch -notext \
        -extensions "$extensao" -days "$dias" -subj "$sujeito" \
        -passin env:SENHA_AC_INTERMEDIARIA -in "$csr" -out "$saida" 2>/dev/null \
        || falhar "a emissão falhou no openssl ca"
    [ -s "$saida" ] || falhar "a emissão falhou no openssl ca"
}
