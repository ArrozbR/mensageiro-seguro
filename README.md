# Mensageiro Seguro com Docker

Protótipo de mensageiro interno para a Rede Cerrado Saúde, no qual médicos, laboratoristas e
recepção trocam mensagens cifradas de ponta a ponta e assinadas digitalmente. O servidor é acessível
somente por HTTPS com autenticação mútua (TLS 1.3 + mTLS) e se apoia em uma infraestrutura de chaves
públicas própria, com AC raiz, AC intermediária e lista de revogação. O modelo de ameaça parte de um
servidor não confiável: nem o provedor de nuvem nem a equipe de TI conseguem ler, alterar, forjar ou
redirecionar mensagens.

Projeto final da disciplina Criptografia Aplicada.
Pontifícia Universidade Católica de Goiás, Escola Politécnica.

## Identificação

| | |
|---|---|
| Aluno | Pedro Blamires Cordeiro |
| Matrícula | 2024.1.0028.0229-4 |
| Curso | Ciência da Computação |
| Disciplina | Criptografia Aplicada — 2026.2-CMP2195/C02 |
| Entrega | Projeto Final — Mensageiro Seguro com Docker (individual, N2) |
| Vídeo | `LINK_DO_VIDEO` |

## Arquitetura

```
                         rede interna Docker "mensageiro"
┌──────────────┐  HTTPS + mTLS   ┌───────────┐   HTTP    ┌──────────────┐
│   cliente    │ ──────────────▶ │   proxy   │ ────────▶ │   servidor   │
│ alice, bruno │   porta 8443    │  (nginx)  │  interno  │  (FastAPI +  │
│     e eva    │                 └───────────┘           │   arquivos)  │
└──────────────┘                       ▲                 └──────────────┘
       ▲  CSR / certificado             │ certificado do servidor e LCR
       │                         ┌──────────────┐
       └──────────────────────── │      ac      │
                                 │ raiz + inter │
                                 └──────────────┘
```

| Serviço | Papel | Tecnologia |
|---|---|---|
| `ac` | AC raiz (usada uma única vez) e AC intermediária, que emite e revoga certificados e publica a LCR | OpenSSL 3, scripts `sh` |
| `servidor` | Diretório de chaves públicas e caixas de entrada; autoriza cada operação pela identidade recebida do proxy | Python 3.12, FastAPI, Uvicorn |
| `proxy` | Termina o TLS 1.3, exige certificado de cliente, aplica a LCR e repassa a identidade ao servidor | nginx 1.27 |
| `cliente` | Linha de comando de cada usuário: gera e guarda chaves, valida chaves alheias, cifra, assina, verifica e decifra | Python 3.12, `cryptography`, `requests` |

Regras respeitadas pela composição:

- o `servidor` usa `expose`, e não `ports`: o único ponto de entrada a partir do hospedeiro é a porta
  8443 do `proxy`, que tem o alias de rede `mensageiro.lab`, igual ao SAN do certificado do servidor;
- a chave da AC raiz é usada apenas por `criar_raiz` e `criar_intermediaria`; a emissão e a revogação
  rotineiras são feitas pela intermediária;
- o par de chaves do certificado de cada usuário é gerado dentro do `cliente`; somente o CSR passa
  para a AC, pelo volume `pedidos`;
- toda chave privada gravada em disco é protegida por senha (detalhes em
  [Onde fica cada chave](#onde-fica-cada-chave));
- o servidor armazena apenas pacotes de chaves públicas e envelopes cifrados.

### Volumes

| Volume | Montado em | Conteúdo |
|---|---|---|
| `dados_ac` | `ac:/ac/dados` | chaves cifradas e bases das duas ACs |
| `publico` | `ac:/ac/publico`, `proxy:/publico` (ro), `cliente:/publico` (ro) | certificados da raiz e da intermediária, cadeia e LCRs |
| `pedidos` | `ac:/ac/pedidos`, `cliente:/pedidos` | CSRs dos usuários e certificados emitidos |
| `dados_proxy` | `ac:/ac/proxy`, `proxy:/proxy` (ro) | certificado do servidor e a chave dele, cifrada |
| `dados_servidor` | `servidor:/dados` | diretório de chaves e caixas de entrada |
| `dados_alice`, `dados_bruno`, `dados_eva` | `cliente:/usuarios/<nome>` | cofre de chaves cifrado de cada usuário |

O volume `dados_servidor` também é montado no `cliente`, em `/servidor-invadido`. Essa montagem existe
apenas para os cenários de ataque que pressupõem um servidor comprometido, conforme admitido pelo
enunciado: é por ela que Eva lê, altera, move e reinjeta envelopes e substitui pacotes de chaves.

## Instalação e execução

Requer Docker com Compose v2 (Docker Desktop no Windows). Os comandos abaixo funcionam no PowerShell e
no Bash; o script de testes exige Bash (no Windows, o Git Bash).

**1. Configurar as senhas**

Copie `.env.exemplo` para `.env` e troque todos os valores. O `.env` está no `.gitignore` e nunca deve
ser versionado. Se ele não existir, o `testar.sh` cria um com senhas aleatórias.

```
MATRICULA=2024.1.0028.0229-4
SENHA_AC_RAIZ=...
SENHA_AC_INTERMEDIARIA=...
SENHA_CHAVE_SERVIDOR=...
TOKEN_PROXY=...
SENHA_ALICE=...
SENHA_BRUNO=...
SENHA_EVA=...
```

As senhas dos usuários estão no `.env` apenas para que o roteiro de testes rode sem intervenção. Sem a
variável correspondente, o cliente pede a senha pelo terminal.

**2. Subir o ambiente**

```bash
docker compose up -d --build
docker compose ps
```

O `proxy` fica aguardando até que a AC emita o certificado do servidor.

**3. Criar a infraestrutura de chaves**

```bash
docker compose exec ac criar_raiz
docker compose exec ac criar_intermediaria
docker compose exec ac emitir_servidor
```

O comando `docker compose exec ac inicializar` executa os três em sequência. O proxy percebe os novos
arquivos e carrega a configuração em até dois segundos.

**4. Registrar os usuários**

```bash
docker compose exec cliente mensageiro registrar alice
docker compose exec ac emitir alice
docker compose exec cliente mensageiro -u alice publicar
```

Repita para `bruno` e `eva`.

**5. Trocar mensagens**

```bash
docker compose exec cliente mensageiro -u alice enviar bruno "Laudo 1001: hemoglobina 13,5 g/dL"
docker compose exec cliente mensageiro -u bruno receber
docker compose exec cliente mensageiro -u bruno enviar alice "Recebido, obrigado."
docker compose exec cliente mensageiro -u alice receber
```

**6. Testar tudo**

```bash
./testar.sh
```

## Comandos

### Cliente (`docker compose exec cliente mensageiro -u <usuario> <comando>`)

| Comando | Descrição |
|---|---|
| `registrar <nome>` | Gera os pares P-256, Ed25519 e X25519, grava o cofre cifrado e envia o CSR à AC. |
| `publicar` | Importa e valida o certificado emitido e publica o pacote de chaves assinado. |
| `diretorio` | Lista os usuários do servidor, validando cada pacote e indicando as chaves fixadas. |
| `enviar <destinatario> "<texto>"` | Valida o destinatário, cifra, assina e deposita o envelope. Aceita `--aceitar-nova-chave`. |
| `receber` | Baixa, verifica e decifra as mensagens pendentes; recusa e registra as inválidas. |
| `historico` | Mostra as mensagens já recebidas, guardadas no cofre cifrado. |
| `impressao` | Mostra a impressão digital das próprias chaves, para conferência por outro canal. |
| `curl [caminho]` | Executa o `curl` com o certificado do usuário (ou `--sem-certificado`). |
| `sondar` | Confere se o proxy aceita handshake TLS. |
| `atacar <cenario>` | Executa um cenário de ataque da Eva, ou `todos`. |

### AC (`docker compose exec ac <comando>`)

| Comando | Descrição |
|---|---|
| `criar_raiz` | Chave ECDSA P-384 cifrada; certificado autoassinado de 10 anos. |
| `criar_intermediaria` | Chave ECDSA P-256 cifrada, emitida pela raiz com `pathlen:0`; gera a LCR da raiz. |
| `emitir_servidor` | Certificado do servidor, de 90 dias, a partir de um CSR. |
| `emitir <usuario>` | Emite o certificado do usuário a partir do CSR em `/ac/pedidos`. |
| `revogar <serial> [motivo]` | Revoga pelo número de série e publica nova LCR. |
| `gerar_lcr` | Publica nova LCR da intermediária. |
| `listar` | Lista os certificados emitidos e o estado de cada um. |
| `serial <usuario>` | Mostra o serial do certificado válido de um usuário. |
| `zerar` | Apaga todo o estado da AC. |

## Infraestrutura de chaves públicas

| Certificado | Chave | Validade | Extensões |
|---|---|---|---|
| AC Raiz Mensageiro 2024.1.0028.0229-4 | ECDSA P-384 | 10 anos | `basicConstraints = critical, CA:TRUE`; `keyUsage = critical, keyCertSign, cRLSign` |
| AC Intermediaria Mensageiro 2024.1.0028.0229-4 | ECDSA P-256 | 5 anos | `basicConstraints = critical, CA:TRUE, pathlen:0`; `keyUsage = critical, keyCertSign, cRLSign` |
| Servidor | ECDSA P-256 | 90 dias | `SAN = DNS:mensageiro.lab`; `extendedKeyUsage = serverAuth` |
| Usuário | ECDSA P-256 | 1 ano | `CN = <usuario>`; `SAN = email:<usuario>@cerradosaude.lab`; `extendedKeyUsage = clientAuth` |

O script de emissão recusa, antes de assinar, o CSR cuja assinatura não confere (prova de posse), o
CSR que solicita `CA:TRUE` e o CSR cujo nome comum difere do usuário informado. A AC não copia
extensões do pedido (`copy_extensions = none`): todas são impostas pela configuração da
intermediária. A conferência da prova de posse lê a saída do `openssl req -verify` em vez do código de
saída, porque o OpenSSL 3.0 devolve 0 mesmo quando a assinatura do pedido falha.

A LCR da raiz é gerada uma única vez, logo após a emissão da intermediária, com validade de um ano. A
da intermediária vale 30 dias e é regenerada a cada revogação. O proxy carrega as duas
(`ssl_crl`), já que a verificação de revogação do nginx exige LCR para cada nível da cadeia.

## Transporte: TLS 1.3 e mTLS

O nginx escuta na porta 8443 com `ssl_protocols TLSv1.3`, `ssl_verify_client on`,
`ssl_client_certificate` apontando para a cadeia da AC e `ssl_verify_depth 2`. Cada requisição chega ao
servidor com três cabeçalhos definidos pelo proxy: `X-SSL-Client-Verify`, `X-SSL-Client-DN` e
`X-SSL-Client-Serial`. O servidor recusa com 403 qualquer requisição cujo cabeçalho de verificação não
seja `SUCCESS` e extrai o nome comum do DN para autorizar cada operação: publicar chaves somente com o
próprio identificador e depositar mensagens somente com o próprio nome como remetente.

Como o `cliente` está na mesma rede que o `servidor`, um usuário poderia tentar falar diretamente com
`servidor:8000` forjando esses cabeçalhos. Para impedir isso, o proxy acrescenta o cabeçalho
`X-Proxy-Token`, com um segredo compartilhado (`TOKEN_PROXY`), comparado pelo servidor em tempo
constante. A senha da chave do servidor e o segredo do proxy são gravados em um `tmpfs`, fora de
qualquer volume.

No cliente, as requisições confiam somente na AC raiz do projeto e exigem TLS 1.3. A chave privada do
certificado do usuário existe em disco apenas dentro do cofre cifrado; para entregá-la ao OpenSSL, o
cliente a serializa cifrada com uma senha aleatória de uso único, em `/dev/shm` (memória), carrega-a no
contexto TLS e apaga o arquivo em seguida.

## Chaves dos usuários e proteção em repouso

Cada usuário guarda tudo em um único arquivo binário, `/usuarios/<nome>/cofre.bin`:

```
sal (16 bytes) || nonce (12 bytes) || AES-256-GCM( chaves + certificado + chaves fixadas + ids recebidos + mensagens )
```

A chave do AES é derivada da senha por scrypt (`n = 2^15`, `r = 8`, `p = 1`) com sal aleatório, e o
identificador do usuário entra como AAD. Isso impede que o cofre de Bruno seja aberto como se fosse o
de Alice. Uma senha incorreta, um arquivo ausente ou um cofre adulterado produzem a mesma mensagem
(`usuário ou senha inválidos`); o detalhe vai para `registro.log`.

### Pacote de chaves publicado

```json
{
  "pacote": { "id": "alice", "ed25519": "<b64>", "x25519": "<b64>", "certificado": "<PEM>", "publicado_em": 1796078029 },
  "assinatura": "Ed25519(pacote)",
  "vinculo": "ECDSA-P256-SHA256(pacote) com a chave do certificado"
}
```

O pacote é serializado de forma canônica (JSON com chaves ordenadas e sem espaços) antes de ser
assinado. A assinatura Ed25519 prova a posse da chave de assinatura; o `vinculo`, feito com a chave do
certificado, amarra as chaves Ed25519 e X25519 à identidade emitida pela AC. O servidor aceita a
publicação somente se o `id` coincidir com o nome comum do certificado do mTLS e se o certificado do
pacote for o mesmo usado na conexão.

### Validação de um pacote alheio

O cliente nunca confia no servidor para validar chaves. Para cada pacote obtido, confere: a cadeia até
a raiz do projeto; a validade dos três certificados; `basicConstraints` e `clientAuth`; o nome comum
igual ao identificador; a autenticidade e a vigência das duas LCRs e a ausência do serial nelas; a
assinatura do `vinculo`; e a assinatura Ed25519. Qualquer falha interrompe a operação.

Em seguida aplica a fixação no primeiro uso: a impressão digital
`SHA-256("mensageiro-v1/impressao" || ed25519 || x25519)` é gravada no cofre no primeiro contato. Se em
um contato posterior a impressão mudar, o cliente exibe um alerta e só prossegue com
`--aceitar-nova-chave`, e ainda assim apenas se o novo pacote passar em todas as verificações.

## Envio de mensagens

```
envelope = {
  cabecalho:  { versao, de, para, id (16 bytes), momento, efemera_pub, sal (16 bytes) },
  nonce:      12 bytes,
  cifrado:    AES-256-GCM(texto) + etiqueta,
  assinatura: Ed25519( "mensageiro-v1/envelope" || tamanho(cabecalho) || cabecalho || nonce || cifrado )
}
```

Passos executados por `cripto.montar_envelope`, depois de `Cliente.pacote_de` validar e fixar o pacote
do destinatário:

1. gera um par X25519 efêmero para a mensagem;
2. calcula o segredo compartilhado entre a chave efêmera e a chave X25519 do destinatário;
3. deriva 32 bytes com HKDF-SHA256, sal aleatório de 16 bytes e
   `info = "mensageiro-v1|<remetente>|<destinatario>"`;
4. monta o cabeçalho e o serializa de forma canônica;
5. cifra com AES-256-GCM, nonce aleatório de 12 bytes e o cabeçalho serializado como AAD;
6. apaga da memória a chave derivada e o segredo compartilhado;
7. assina cabeçalho, nonce e cifrado com Ed25519.

O comprimento do cabeçalho entra na assinatura para que a fronteira entre cabeçalho e cifrado seja
inequívoca, e o rótulo de domínio impede que uma assinatura de envelope seja confundida com qualquer
outra assinatura feita pela mesma chave, como a do pacote de chaves.

### Justificativas pedidas na Etapa 5

**Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens.** Com uma chave nova por
mensagem, o segredo compartilhado, e portanto a chave AES, é diferente a cada envio, mesmo entre o
mesmo par de usuários. O vazamento da chave de uma mensagem não expõe nenhuma outra, e a parte privada
efêmera é descartada logo após a cifragem, sem nunca tocar o disco. Se a chave estática do remetente
fosse usada, todas as mensagens de Alice para Bruno dependeriam de um único segredo; um vazamento
expunha todo o histórico. A chave efêmera também dispensa a chave X25519 do remetente: a autenticação
fica a cargo da assinatura Ed25519, e a troca de chaves cuida apenas do sigilo. Como a chave X25519 do
destinatário é de longa duração, o comprometimento dela ainda expõe as mensagens já recebidas; sigilo
futuro completo exigiria um ratchet no estilo do Signal, previsto como extensão opcional.

**Por que o cabeçalho entra como AAD, e não é cifrado.** O servidor precisa ler o destinatário para
entregar o envelope, e o destinatário precisa ler remetente, chave efêmera e sal antes de decifrar:
sem eles não há como derivar a chave. Esses campos não são secretos, mas precisam ser íntegros. Como
AAD, o cabeçalho é autenticado pela etiqueta do GCM sem ser cifrado: qualquer alteração, como trocar o
destinatário, adiantar o momento ou substituir a chave efêmera, faz a decifragem falhar. Cifrar o
cabeçalho não traria sigilo real, porque o servidor já conhece remetente e destinatário pela conexão
mTLS e pela caixa em que deposita o envelope.

**Por que se assina o texto cifrado, e não o texto claro.** Assinando o cifrado, o destinatário
verifica a autoria antes de qualquer operação com a chave privada X25519 e antes de decifrar: um
envelope forjado ou adulterado é descartado sem gastar processamento e sem expor o comportamento da
decifragem, que poderia servir de oráculo. A assinatura sobre o cifrado também permite que qualquer
auditor verifique a origem de um envelope armazenado sem ter acesso ao conteúdo, o que atende à
exigência de não repúdio sem quebrar o sigilo perante o servidor. Por fim, como a assinatura cobre
também o cabeçalho, ela vincula o conteúdo ao destinatário: um envelope assinado para Bruno não pode
ser reapresentado como se fosse para outra pessoa.

**Por que o remetente e o destinatário entram no `info` da HKDF.** O `info` amarra a chave derivada ao
contexto em que foi calculada. Se Eva alterasse o remetente ou o destinatário do cabeçalho, além de
invalidar a assinatura e a etiqueta, levaria o destinatário a derivar uma chave diferente da usada na
cifragem. A separação por protocolo e por par de usuários também impede que um mesmo segredo
compartilhado seja reaproveitado em outro contexto, como em outra versão do protocolo ou em outra
direção da conversa, gerando a mesma chave.

## Recebimento e verificações

`cripto.abrir_envelope` executa as verificações nesta ordem. A mensagem só é exibida se todas forem
satisfeitas; caso contrário, é descartada, removida do servidor e o motivo vai para `registro.log`.

| Nº | Verificação | Ataque que impede | Mensagem ao usuário |
|---|---|---|---|
| 1 | O destinatário do cabeçalho é o próprio usuário | envelope redirecionado | `destinatário não confere` |
| 2 | Pacote do remetente válido: cadeia, validade, LCR e chave fixada | substituição de chave, certificado revogado | `remetente não confiável` |
| 3 | A assinatura Ed25519 confere | falsificação de remetente, adulteração | `assinatura inválida` |
| 4 | Momento entre 7 dias no passado e 5 minutos no futuro | mensagens antigas reapresentadas | `mensagem fora da janela de tempo` |
| 5 | Identificador ainda não recebido (registro no cofre) | repetição | `mensagem repetida` |
| 6 | Decifragem AES-GCM com o cabeçalho como AAD | adulteração do cifrado ou do cabeçalho | `falha na decifragem: conteúdo adulterado` |

Os identificadores recebidos ficam no cofre cifrado e são descartados depois de oito dias, quando a
janela de tempo já recusaria a mensagem de qualquer forma. As mensagens aceitas também ficam no cofre,
protegidas pela mesma senha.

## Cenários de ataque

`docker compose exec cliente mensageiro -u eva atacar <cenario>` executa um cenário e termina com uma
linha `[ataque <cenario>] BLOQUEADO — <mecanismo>`. `atacar todos` executa os nove primeiros; o
cenário `revogado` depende da revogação do certificado de Eva pela AC.

| Cenário | O que Eva faz | Resultado observado | Mecanismo |
|---|---|---|---|
| `sem-certificado` | conecta-se sem certificado de cliente | HTTP 400, `No required SSL certificate was sent` | `ssl_verify_client on` |
| `ac-falsa` | cria a própria AC, com o mesmo nome da intermediária, e um certificado `CN=alice` | HTTP 400, `The SSL certificate error` | cadeia não termina na raiz do projeto |
| `publicar-como-bruno` | publica um pacote com `id=bruno` | HTTP 403, `o certificado apresentado é de eva, não de bruno` | servidor compara `id` e CN do mTLS |
| `ler-servidor` | lê todos os arquivos do servidor | nenhum trecho do texto encontrado | cifragem de ponta a ponta |
| `adulterar` | inverte um bit do cifrado; em outro envelope, altera o cabeçalho | `assinatura inválida` nos dois casos | Ed25519 sobre cabeçalho, nonce e cifrado; GCM como segunda barreira |
| `redirecionar` | move para Bruno um envelope de Alice para Eva; em outro, troca também o campo `para` | `destinatário não confere`; `assinatura inválida` | verificação 1 e assinatura do cabeçalho |
| `repetir` | reinjeta um envelope legítimo já entregue | `mensagem repetida` | registro local de identificadores |
| `falsificar` | envia, com remetente `alice`, um envelope assinado com a chave dela | API: HTTP 403; injetado no servidor: `assinatura inválida` | remetente conferido pelo servidor e pela chave publicada de Alice |
| `trocar-chave` | substitui o pacote de Bruno por um com as chaves dela | alerta de chave alterada; envio interrompido | fixação no primeiro uso |
| `revogado` | conecta-se depois da revogação | HTTP 400; Alice também recusa o pacote de Eva | LCR no proxy e no cliente |

## Testes automatizados

O `testar.sh` sobe os contêineres, recria a AC do zero, apaga os dados do servidor e dos usuários,
registra Alice, Bruno e Eva, troca mensagens nos dois sentidos, executa os dez cenários de ataque,
revoga o certificado de Eva e roda os testes unitários de `cripto.py` com `pytest`. Cada teste imprime
`OK` ou `FALHOU`; ao final aparece o total aprovado.

```bash
docker compose up -d --build
./testar.sh
```

```
Resultado: 53 de 53 testes aprovados
```

A saída completa está em `testes/resultados.md`. Os testes unitários ficam em
`cliente/testes/test_cripto.py` e podem ser executados isoladamente:

```bash
docker compose exec cliente python -m pytest -q testes
```

## Parâmetros criptográficos

| Uso | Algoritmo e parâmetros |
|---|---|
| Certificados | ECDSA P-384 (raiz) e P-256 (intermediária, servidor e usuários), SHA-256/384 |
| Transporte | TLS 1.3 exclusivamente, autenticação mútua por certificado |
| Troca de chaves | X25519, com par efêmero por mensagem |
| Derivação da chave da mensagem | HKDF-SHA256, 32 bytes, sal de 16 bytes, `info = mensageiro-v1\|de\|para` |
| Cifragem da mensagem | AES-256-GCM, nonce aleatório de 12 bytes, cabeçalho canônico como AAD |
| Assinatura | Ed25519 sobre cabeçalho, nonce e cifrado, com rótulo de domínio e comprimento do cabeçalho |
| Vínculo das chaves ao certificado | ECDSA P-256 com SHA-256 sobre o pacote canônico |
| Proteção em repouso | scrypt (`n = 2^15`, `r = 8`, `p = 1`) + AES-256-GCM, AAD = identificador |
| Impressão digital | SHA-256 com rótulo de domínio sobre as chaves Ed25519 e X25519 |
| Identificador da mensagem | 16 bytes aleatórios |

Todas as operações usam a biblioteca `cryptography` ou o OpenSSL. Nenhum algoritmo foi implementado à
mão.

## Onde fica cada chave

| Chave | Gerada em | Guardada em | Proteção |
|---|---|---|---|
| Privada da AC raiz | `ac` | `dados_ac` | cifrada com `SENHA_AC_RAIZ`; usada só na criação da intermediária e da LCR da raiz |
| Privada da AC intermediária | `ac` | `dados_ac` | cifrada com `SENHA_AC_INTERMEDIARIA` |
| Privada do servidor | `ac` | `dados_proxy` | cifrada com `SENHA_CHAVE_SERVIDOR`, entregue ao nginx por `ssl_password_file` em `tmpfs` |
| Privada do certificado do usuário | `cliente` | cofre do usuário | scrypt + AES-GCM; em uso, cópia cifrada temporária em `/dev/shm` |
| Privadas Ed25519 e X25519 do usuário | `cliente` | cofre do usuário | scrypt + AES-GCM |
| Efêmera X25519 | `cliente` do remetente | somente memória | descartada após a cifragem |
| Chave AES da mensagem | derivada nos dois clientes | somente memória | sobrescrita com zeros após o uso |

## Limitações

As limitações abaixo são fronteiras de escopo do protótipo.

**Metadados visíveis para o servidor.** O servidor sabe quem fala com quem, quando e qual o tamanho de
cada mensagem. A cifragem de ponta a ponta protege o conteúdo, não os metadados. Ocultá-los exigiria
técnicas como remetente selado, preenchimento de tamanho e tráfego de cobertura, fora do escopo.

**Primeiro contato.** A fixação de chaves protege contra trocas posteriores, mas não contra um pacote
falso apresentado antes do primeiro contato. Nesse ponto a proteção vem do certificado: um pacote só é
aceito se estiver vinculado a um certificado emitido pela AC para aquele identificador. A conferência
das impressões digitais por outro canal (`mensageiro impressao`) cobre o caso de uma AC comprometida.

**Sigilo futuro parcial.** A chave efêmera protege cada mensagem isoladamente, mas o comprometimento da
chave X25519 de longa duração do destinatário expõe as mensagens que ele já recebeu e que ainda estejam
guardadas em algum lugar. Um ratchet de chaves resolveria essa lacuna.

**Latência da revogação.** A revogação vale para o proxy assim que a nova LCR é publicada, mas um
cliente só a percebe na próxima validação de pacote. Não há OCSP.

**Apagamento de memória em Python.** As chaves derivadas são sobrescritas com zeros ao final do uso,
mas o interpretador e a biblioteca podem manter cópias internas que o código não controla. O
apagamento é de melhor esforço.

**Ambiente de demonstração.** Os três usuários compartilham o mesmo contêiner `cliente`, cada um com
seu volume e sua senha; em produção, cada um usaria o próprio dispositivo. As senhas dos usuários ficam
no `.env` para viabilizar os testes automáticos. A montagem do volume do servidor no `cliente` existe
apenas para simular o servidor invadido nos cenários de ataque.

**Disponibilidade.** Um servidor comprometido não consegue ler nem forjar mensagens, mas pode
apagá-las ou deixar de entregá-las. O protocolo detecta adulteração, não supressão.

## Estrutura

```
mensageiro/
├── docker-compose.yml
├── .env.exemplo
├── testar.sh                 testes automatizados de ponta a ponta
├── ac/
│   ├── Dockerfile
│   ├── openssl/              raiz.cnf, intermediaria.cnf
│   └── scripts/              criar_raiz, criar_intermediaria, emitir_servidor, emitir,
│                             revogar, gerar_lcr, listar, serial, zerar, inicializar
├── proxy/
│   ├── Dockerfile
│   ├── nginx.conf            TLS 1.3, mTLS, LCR e cabeçalhos de identidade
│   └── iniciar.sh            aguarda os certificados e recarrega o nginx quando mudam
├── servidor/
│   ├── Dockerfile
│   ├── app.py                diretório de chaves e caixas de entrada
│   └── requirements.txt
├── cliente/
│   ├── Dockerfile
│   ├── mensageiro.py         interface de linha de comando e comunicação mTLS
│   ├── cripto.py             funções criptográficas
│   ├── ataques.py            cenários da Eva
│   ├── requirements.txt
│   └── testes/test_cripto.py
└── testes/
    └── resultados.md
```

Nenhuma chamada de rede ocorre em `cripto.py`, e nenhuma operação criptográfica é implementada em
`mensageiro.py`: a interface apenas encadeia as funções de `cripto.py`, que podem ser auditadas e
testadas isoladamente.

## Referências

IETF. RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3. 2018. IETF. RFC 5280: Internet
X.509 Public Key Infrastructure Certificate and CRL Profile. 2008. IETF. RFC 7748: Elliptic Curves for
Security. 2016. IETF. RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF). 2010.
IETF. RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA). 2017. IETF. RFC 7914: The scrypt
Password-Based Key Derivation Function. 2016. NIST. SP 800-38D: Galois/Counter Mode (GCM) and GMAC.
2007. Signal. The X3DH Key Agreement Protocol. Documentação da biblioteca `cryptography`:
`https://cryptography.io`. Documentação do nginx, módulo `ngx_http_ssl_module`:
`https://nginx.org/en/docs/`.
