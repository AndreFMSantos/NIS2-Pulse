# Guia de verificação rápida: o que a internet vê do seu domínio

Para uma organização pequena, ou o consultor que a ajuda. Cerca de 30 minutos, sem instalar nada em nenhum servidor. Versão em inglês: [quick-check-guide.md](quick-check-guide.md).

> **Isto não é uma auditoria nem uma certificação.** A ferramenta só olha para o que qualquer pessoa observa do exterior: DNS, autenticação de correio, TLS e encaminhamento. Não vê processos, fornecedores, formação nem controlos internos, por isso não dá uma «percentagem de conformidade» e não decide se a sua organização está abrangida pela NIS2 ou pelo Decreto-Lei 125/2025. O enquadramento legal é a leitura do próprio projeto e não foi revisto por um jurista.

## 1. Obter o programa

Descarregue da página de versões o arquivo do seu sistema (`linux_amd64`, `linux_arm64`, `darwin_arm64` para Macs com chip Apple, `darwin_amd64` para Macs Intel), juntamente com o `SHA256SUMS`. Verifique e desempacote:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # no macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf nis2-pulse_*_linux_amd64.tar.gz
./nis2-pulse_*/nis2-pulse version
```

Ou compile a partir do código (precisa do Go): `make build` e use `./bin/nis2-pulse`.

## 2. Correr a verificação passiva

Só lê o DNS público e um registo público de encaminhamento (RIPEstat). Não toca em nenhum dos seus servidores. Troque `example.pt` pelo seu domínio.

```bash
nis2-pulse scan example.pt --format md > relatorio.md
```

O relatório sai em português; para inglês junte `--lang en`. Acrescente o que só você sabe:

- `--dkim-selector seletor1,seletor2`: os seletores DKIM do seu fornecedor de correio. Veja a etiqueta `s=` do cabeçalho `DKIM-Signature` de qualquer mensagem que enviou. Sem isto, o DKIM aparece «sem veredito», nunca como falha.
- `--subdomain mail,blog`: subdomínios que recebem correio, porque não se conseguem listar a partir do DNS.
- `--entity eei` ou `--entity public`, e `--reg2690 yes|no`: escolhem as referências legais mostradas. São uma declaração; não mudam nenhum achado nem nota.

## 3. Opcional: a verificação ativa

```bash
nis2-pulse scan example.pt --active --format md > relatorio-ativo.md
```

Liga-se também aos seus servidores web e de correio (TLS, certificado, cabeçalhos, MTA-STS, STARTTLS) e deixa registos nos logs deles. **Use-a só em sistemas seus, ou com o consentimento escrito do dono, incluindo o seu fornecedor de correio ou alojamento.** A lei portuguesa (art. 8.º-A da Lei 109/2009, acrescentado pelo art. 7.º do Decreto-Lei 125/2025) não dá uma permissão geral para testar sistemas de outros.

## 4. Ler o relatório

1. **Resumo por área.** Cada área (correio, DNS, transporte, encaminhamento) tem uma nota de higiene de 0 a 100. Começa em 100 e perde pontos por cada falha ou aviso. As áreas em que nenhuma verificação chegou a um veredito mostram `n/a`.
2. **Pontos a corrigir.** Cada um diz o que está mal, porque importa, quem o corrige (a organização ou o fornecedor), e traz um exemplo e um comando para confirmar a correção.
3. **Comece pelas falhas de correio e DNS.** Primeiras correções típicas: um SPF que termina em `-all`, uma política DMARC `p=quarantine` ou `p=reject` com endereço de relatórios, o DNSSEC assinado no registador e um registo CAA com a sua autoridade de certificação.
4. **Anexo A.** Fontes e referências legais, com citações literais que pode conferir.

Uma linha «sem veredito» quer dizer que a verificação não conseguiu decidir (tempo esgotado, servidor inalcançável); não é um «passa».

## 5. Corrigir e voltar a correr

Depois de cada alteração, espere que as caches de DNS expirem e corra o mesmo comando. Guarde os relatórios: a diferença entre duas datas é a prova de que algo melhorou.

## 6. Opcional: vigiar

```bash
nis2-pulse watch --ntfy-url-file ~/.config/nis2-pulse/ntfy-url --remind-days 30 example.pt
```

envia uma notificação para um tópico [ntfy](https://ntfy.sh) seu quando algo piora. Corra-o todos os dias pelo cron ou por um temporizador do systemd, ou use o modo `serve`, sempre ligado. Ver [operations-and-safety.md](operations-and-safety.md).

## 7. Opcional: os seus fornecedores

Ponha um domínio por linha (`domain` ou `domain;nome`) em `fornecedores.txt` e corra `nis2-pulse suppliers fornecedores.txt --format md`. O resultado compara até 50 fornecedores, só de forma passiva, por ordem de necessidade, sem nota global.

## Se encontrar uma vulnerabilidade no sistema de outra entidade

Comunique-a de imediato à entidade afetada e, sem demora, ao CERT.PT, pelo canal que o CERT.PT indicar, e só a torne pública como o CERT.PT indicar (Instrução Técnica 01/2026 do CNCS). Ver a nota legal em [reports-and-legal-framing.md](reports-and-legal-framing.md#legal-note-full-text).
