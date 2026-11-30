# Roteiro de verificação — resultados observados

Ambiente: Docker Compose v2, quatro serviços (`ac`, `servidor`, `proxy`, `cliente`) na rede interna
`mensageiro`. Imagens baseadas em `python:3.12-slim` e `nginx:1.27-alpine`, com `cryptography`
46.0.3, FastAPI 0.121.0 e OpenSSL 3.

As saídas abaixo foram copiadas da execução real dos comandos. Seriais, impressões digitais,
identificadores e horários mudam a cada execução.

---

## Execução completa do `testar.sh`

**Procedimento.** A partir de um estado limpo, sem `.env` e sem volumes:

```bash
docker compose down -v
docker compose up -d --build
./testar.sh
```

**Resultado observado.**

```

== Preparação
arquivo .env criado com senhas aleatórias

== Etapa 1 — Ambiente Docker
OK      os quatro serviços estão em execução
OK      o servidor responde pelo nome na rede interna
OK      o servidor não publica porta no hospedeiro
OK      o servidor recusa cabeçalhos forjados sem passar pelo proxy

== Recriação do estado
OK      estado da AC apagado
OK      dados do servidor e dos usuários apagados

== Etapa 2 — Infraestrutura de chaves públicas
OK      AC raiz criada
OK      AC intermediária criada pela raiz
OK      certificado do servidor emitido pela intermediária
OK      raiz: CA:TRUE e keyCertSign/cRLSign críticos
OK      intermediária: pathlen:0
OK      cadeia do servidor confere
OK      servidor: SAN mensageiro.lab e serverAuth
OK      CSR que pede CA:TRUE é recusado
OK      CSR adulterado é recusado (prova de posse)

== Etapa 3 — HTTPS com TLS 1.3 e mTLS
OK      proxy recarregou os novos certificados
OK      handshake em TLS 1.3 com cadeia de três níveis
OK      TLS 1.2 é recusado pelo proxy
OK      requisição sem certificado de cliente é recusada (HTTP 400)

== Etapa 4 — Chaves dos usuários
OK      alice registrado (chaves geradas e CSR enviado)
OK      certificado de alice emitido pela AC
OK      pacote de chaves de alice publicado
OK      bruno registrado (chaves geradas e CSR enviado)
OK      certificado de bruno emitido pela AC
OK      pacote de chaves de bruno publicado
OK      eva registrado (chaves geradas e CSR enviado)
OK      certificado de eva emitido pela AC
OK      pacote de chaves de eva publicado
OK      certificado de alice: clientAuth e e-mail no SAN
OK      cadeia do certificado de bruno confere
OK      requisição com o certificado de alice é aceita
OK      o arquivo de chaves não contém trecho legível
OK      senha incorreta é recusada
OK      o diretório lista alice e bruno

== Etapas 5 e 6 — Mensagens cifradas de ponta a ponta
OK      alice envia a bruno
OK      o envelope guardado no servidor não contém o texto
OK      bruno recebe e lê a mensagem de alice
OK      bruno responde a alice
OK      alice recebe a resposta
OK      o mesmo texto produz envelopes completamente diferentes
OK      bruno lê as duas mensagens

== Etapa 7 — Cenários de ataque
OK      ataque sem-certificado bloqueado
OK      ataque ac-falsa bloqueado
OK      ataque publicar-como-bruno bloqueado
OK      ataque ler-servidor bloqueado
OK      ataque adulterar bloqueado
OK      ataque redirecionar bloqueado
OK      ataque repetir bloqueado
OK      ataque falsificar bloqueado
OK      ataque trocar-chave bloqueado

== Revogação
OK      certificado de eva (158D6025B0B29DEB967BE9F15B19DCD4) revogado e nova LCR publicada
OK      ataque revogado bloqueado

== Testes unitários de cripto.py
OK      pytest

Resultado: 53 de 53 testes aprovados
```

**Interpretação.** O script cria o `.env` com senhas aleatórias quando ele não existe, recria a AC e
os dados do zero, e confere cada etapa do enunciado sem intervenção manual. A execução repetida sobre o
mesmo ambiente produz o mesmo resultado, porque cada rodada começa apagando o estado anterior.

---

## Cenários de ataque

**Procedimento.** Com Alice, Bruno e Eva registrados:

```bash
docker compose exec cliente mensageiro -u eva atacar todos
```

**Resultado observado.**

```
--- cenário sem-certificado
    eva conecta-se ao proxy sem apresentar certificado de cliente
[ataque sem-certificado] BLOQUEADO — conexão recusada pelo proxy: HTTP 400 (400 No required SSL certificate was sent)
--- cenário ac-falsa
    eva cria a própria AC, com nome idêntico ao da intermediária, e emite um certificado com CN=alice
[ataque ac-falsa] BLOQUEADO — conexão recusada pelo proxy: HTTP 400 (400 The SSL certificate error)
--- cenário publicar-como-bruno
    eva monta um pacote com id=bruno, com as próprias chaves, e publica usando o próprio certificado
[ataque publicar-como-bruno] BLOQUEADO — recusado pelo servidor: HTTP 403 (o certificado apresentado é de eva, não de bruno)
--- cenário ler-servidor
    alice enviou a bruno: 'Laudo 4471 - paciente Maria S.: hemoglobina glicada 9,8% (alterado)'
    eva (servidor invadido) lê 4 arquivo(s) em /servidor-invadido
    envelope guardado: cifrado=X8Ba/5iSQtA7GdpNJ1plKT6BM7721TycuTZuK7CI…
[ataque ler-servidor] BLOQUEADO — nenhum texto legível em 4 arquivo(s) do servidor
--- cenário adulterar
    eva inverteu 1 bit do cifrado em caixas/bruno/ec1f8e13b1bf11e576917edae22102b6.json
    eva alterou o campo 'momento' do cabeçalho em caixas/bruno/0cdd5360b6d243de800c47a47e7d1fdb.json
[ataque adulterar] BLOQUEADO — cifrado alterado → assinatura inválida; cabeçalho alterado → assinatura inválida
--- cenário redirecionar
    eva move para a caixa de bruno um envelope que alice endereçou a eva, sem alterá-lo
    eva troca o campo 'para' de eva para bruno e move o envelope
[ataque redirecionar] BLOQUEADO — envelope movido → destinatário não confere; destinatário trocado → assinatura inválida
--- cenário repetir
    eva copia do servidor o envelope legítimo de alice para bruno
    bruno recebe a mensagem original: aceita
    eva devolve a cópia à caixa de bruno
[ataque repetir] BLOQUEADO — mensagem repetida
--- cenário falsificar
    eva monta um envelope com remetente alice, cifrado para bruno e assinado com a chave dela
    envio pela API: HTTP 403 (remetente do cabeçalho (alice) difere do certificado (eva))
    eva injeta o envelope direto na caixa de bruno (servidor invadido)
[ataque falsificar] BLOQUEADO — API recusou (403) e bruno recusou: assinatura inválida
--- cenário trocar-chave
    alice já conversa com bruno; impressão fixada: 47F9 F539 2C3C C256 9A9C A687 01DA 1BD0
    eva substitui no servidor o pacote de bruno por um pacote com as chaves dela
    cliente de alice: ALERTA: as chaves de bruno mudaram desde o primeiro contato (certificado pertence a 'eva', não a 'bruno')
      fixada 47F9 F539 2C3C C256 9A9C A687 01DA 1BD0 | recebida 1E2E C883 FF99 33E6 B85F 4A01 2FC4 D6E8
[ataque trocar-chave] BLOQUEADO — alerta de chave alterada no cliente de alice; envio interrompido
```

**Interpretação.** Os três primeiros cenários são barrados antes de qualquer criptografia de
mensagem: pelo proxy, que exige um certificado emitido pela AC do projeto, e pelo servidor, que
compara o identificador do pacote com o nome comum do certificado. Os demais simulam um servidor
invadido, com acesso direto ao volume de dados, e mostram que, mesmo assim, o conteúdo continua
ilegível e qualquer alteração, redirecionamento, repetição ou falsificação é detectada no cliente do
destinatário. No cenário `adulterar`, a assinatura Ed25519 recusa o envelope antes da decifragem; a
etiqueta do GCM é a segunda barreira, exercitada pelo teste unitário
`test_gcm_detecta_alteracao_mesmo_com_assinatura_refeita`.

---

## Revogação

**Procedimento.**

```bash
docker compose exec ac listar
docker compose exec ac revogar <serial de eva>
docker compose exec cliente mensageiro -u eva atacar revogado
```

**Resultado observado.**

```
SERIAL                             ESTADO    TITULAR
1688B5B4A837F432E4F6A320BA584CC0   válido   mensageiro.lab
1688B5B4A837F432E4F6A320BA584CC1   válido   alice
1688B5B4A837F432E4F6A320BA584CC2   válido   bruno
1688B5B4A837F432E4F6A320BA584CC3   válido   eva
[ac] certificado 1688B5B4A837F432E4F6A320BA584CC3 (CN=eva,O=Rede Cerrado Saude,C=BR) revogado: cessationOfOperation
[ac] nova LCR publicada: 1 certificado(s) revogado(s)
--- cenário revogado
    eva tenta conectar-se com o próprio certificado, revogado pela AC
[ataque revogado] BLOQUEADO — conexão recusada pela LCR: HTTP 400 (400 The SSL certificate error); o cliente de alice também recusa o pacote de eva: certificado de eva revogado
```

O log do proxy registra a recarga automática:

```
proxy-1  | [proxy] certificados ou LCR alterados: configuração recarregada
```

**Interpretação.** A nova LCR é publicada no volume `publico`; o proxy detecta a mudança e recarrega
o nginx sem reiniciar o contêiner. A partir daí, o certificado de Eva é recusado no handshake, e os
clientes que consultam o pacote dela também o recusam, porque validam a LCR localmente.
