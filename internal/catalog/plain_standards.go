package catalog

// plainStandards explains the technical standards. Keys are SourceKey values.
var plainStandards = map[string]bilingual{
	`CA/Browser Forum, Baseline Requirements, 6.3.2 | Subscriber Certificates issued on or after 2026-03-15 and before 2027-03-15 SHOULD NOT have a Validity Period greater than 199 days and MUST NOT have a Validity Period greater than 200 days`: {
		PT: Plain{Meaning: `Vale para certificados de sites emitidos de 15-03-2026 a 14-03-2027: a regra proíbe validade total acima de 200 dias e desaconselha acima de 199. São regras para as autoridades de certificação que emitem certificados de confiança pública. Certificados emitidos noutras datas têm outros limites, indicados na mesma secção.`},
		EN: Plain{Meaning: `For website certificates issued from 2026-03-15 to 2027-03-14: a total validity above 200 days is forbidden, and above 199 days is advised against. These are rules for the certificate authorities that issue publicly trusted certificates. Certificates issued on other dates have other limits, listed in the same section.`},
	},
	`CA/Browser Forum, Baseline Requirements, 6.3.2 | Subscriber Certificates issued on or after 2027-03-15 and before 2029-03-15 SHOULD NOT have a Validity Period greater than 99 days and MUST NOT have a Validity Period greater than 100 days`: {
		PT: Plain{Meaning: `Vale para certificados de sites emitidos de 15-03-2027 a 14-03-2029: a regra proíbe validade total acima de 100 dias e desaconselha acima de 99. São regras para as autoridades de certificação que emitem certificados de confiança pública. Um certificado emitido antes dessa data segue o limite da sua data de emissão.`},
		EN: Plain{Meaning: `For website certificates issued from 2027-03-15 to 2029-03-14: a total validity above 100 days is forbidden, and above 99 days is advised against. These are rules for the certificate authorities that issue publicly trusted certificates. A certificate issued before that date follows the limit of its own issue date.`},
	},
	`IANA, TLS Cipher Suites (coluna Recommended) | `: {
		PT: Plain{Meaning: `Lista oficial das suites TLS (combinações de algoritmos de uma ligação). Na coluna Recommended, Y quer dizer recomendada pelo IETF. N não significa que tenha falhas: pode só não ter passado por esse consenso ou servir casos específicos. D é desencorajada: não se deve ou não se pode usar, conforme o caso, a ver nas referências. A ferramenta usa os nomes das suites e esta coluna.`},
		EN: Plain{Meaning: `The official list of TLS suites (the algorithm combinations of a connection). In the Recommended column, Y means recommended by the IETF. N does not mean flawed: it may only lack that consensus or fit specific cases. D means discouraged: it should not or must not be used, depending on the case; see the references. The tool takes the suite names and this column.`},
	},
	`Mozilla Server Side TLS 6.0, perfil intermediate, campo certificate_signatures (sha256WithRSAEncryption, ecdsa-with-SHA256 ou superior) | `: {
		PT: Plain{Meaning: `Guia da Mozilla para configurar servidores TLS. No perfil intermédio (intermediate), a lista de assinaturas de certificados só inclui opções com SHA-256 ou mais forte, com RSA ou ECDSA. É uma recomendação de configuração, não uma norma obrigatória. A ferramenta apoia-se nela para avaliar a assinatura dos certificados; assinaturas com SHA-1 ou MD5 ficam fora dessa lista.`},
		EN: Plain{Meaning: `Mozilla's guide for configuring TLS servers. In its intermediate profile, the list of certificate signatures contains only options with SHA-256 or stronger, with RSA or ECDSA. It is configuration advice, not a binding standard. The tool relies on it to judge certificate signatures; signatures with SHA-1 or MD5 are not on that list.`},
	},
	`Mozilla Server Side TLS 6.0, perfil intermediate, campo rsa_key_size = 2048 | `: {
		PT: Plain{Meaning: `Guia da Mozilla para configurar servidores TLS. O perfil intermédio (intermediate) indica 2048 bits como tamanho da chave RSA. É uma recomendação de configuração, não uma norma obrigatória. A ferramenta usa este valor como o mínimo para chaves RSA de certificados. Este campo não diz nada sobre os outros tipos de chave.`},
		EN: Plain{Meaning: `Mozilla's guide for configuring TLS servers. Its intermediate profile gives 2048 bits as the RSA key size. It is configuration advice, not a binding standard. The tool uses this value as the minimum for RSA certificate keys. This field says nothing about other key types.`},
	},
	`RFC 10015 §2 | Clients MUST NOT offer and servers MUST NOT select non-ephemeral FFDH cipher suites in (D)TLS 1.2 connections.`: {
		PT: Plain{Meaning: `Em TLS 1.2, os servidores estão proibidos de escolher suites com troca de chaves Diffie-Hellman não efémera (DH fixo), porque não oferecem sigilo futuro e dependem de parâmetros difíceis de validar.`},
		EN: Plain{Meaning: `In TLS 1.2, servers must not select non-ephemeral Diffie-Hellman (fixed DH) cipher suites, because they provide no forward secrecy and rely on hard-to-validate parameters.`},
	},
	`RFC 10015 §3 | Clients MUST NOT offer and servers MUST NOT select FFDHE cipher suites in (D)TLS 1.2 connections.`: {
		PT: Plain{Meaning: `Em TLS 1.2, os servidores estão proibidos de escolher suites DHE de corpo finito (FFDHE), por vulnerabilidades na negociação de parâmetros e menor margem face a ECDHE.`},
		EN: Plain{Meaning: `In TLS 1.2, servers must not select finite-field ephemeral Diffie-Hellman (FFDHE) cipher suites, due to parameter negotiation weaknesses and weaker security margins than ECDHE.`},
	},
	`RFC 10015 §4 | Clients MUST NOT offer and servers MUST NOT select RSA cipher suites in (D)TLS 1.2 connections.`: {
		PT: Plain{Meaning: `Em TLS 1.2, os servidores estão proibidos de escolher suites com troca de chaves RSA estática, que não garantem sigilo futuro e ficam expostas a ataques de decifração no futuro.`},
		EN: Plain{Meaning: `In TLS 1.2, servers must not select static RSA key-exchange cipher suites, which give no forward secrecy and remain vulnerable to decryption attacks.`},
	},
	`RFC 10015 §1 | RSA key exchange offers no forward secrecy, by construction`: {
		PT: Plain{Meaning: `Na troca de chaves RSA do TLS 1.2 (e do DTLS 1.2, a variante para UDP), a própria forma de funcionar não dá sigilo futuro: quem guardar o tráfego e obtiver mais tarde a chave privada do servidor pode decifrá-lo. A frase fala deste método de combinar chaves, não de certificados com chave RSA em geral.`},
		EN: Plain{Meaning: `In the RSA key exchange of TLS 1.2 (and DTLS 1.2, the variant over UDP), the design itself gives no forward secrecy: someone who records the traffic and later gets the server's private key can decrypt it. The sentence is about this way of agreeing on keys, not about certificates with RSA keys in general.`},
	},
	`RFC 2181 §10.3 | This domain name must have as its value one or more address records.`: {
		PT: Plain{Meaning: `Fala do nome para onde aponta um registo MX (servidor de correio) ou NS (servidor de nomes). Esse nome tem de ter pelo menos um registo de endereço IP e, segundo a mesma secção, não pode ser um alias (CNAME). Sem endereço, quem envia correio não sabe a que máquina ligar-se.`},
		EN: Plain{Meaning: `This is about the name that an MX record (mail server) or NS record (name server) points to. That name must have at least one IP address record and, according to the same section, must not be an alias (CNAME). Without an address, a mail sender does not know which machine to connect to.`},
	},
	`RFC 3207 | allows an SMTP server and client to use TLS (Transport Layer Security) to provide private, authenticated communication over the Internet`: {
		PT: Plain{Meaning: `Descreve a extensão STARTTLS: permite que dois sistemas de correio passem uma ligação SMTP para TLS, que a pode cifrar e confirmar identidades. Importa porque, sem TLS, as mensagens podem ser lidas ou alteradas pelo caminho. A frase diz para que serve a extensão; não obriga, por si só, um servidor a oferecê-la, e protege só esse troço, não todo o percurso da mensagem.`},
		EN: Plain{Meaning: `This describes the STARTTLS extension: it lets two mail systems switch an SMTP connection to TLS, which can encrypt it and confirm identities. It matters because without TLS, messages can be read or changed on the way. The sentence says what the extension is for; on its own it does not oblige a server to offer it, and it protects only that hop, not the whole path of a message.`},
	},
	`RFC 4034 §3.1.5 | MUST NOT be used for authentication after the expiration date`: {
		PT: Plain{Meaning: `Cada assinatura DNSSEC tem data de início e de fim. A norma proíbe usá-la para confirmar que uma resposta DNS é autêntica depois da data de fim (e também antes da data de início). Se as assinaturas não forem renovadas a tempo, quem as valida deixa de as aceitar. A norma não define com que antecedência avisar.`},
		EN: Plain{Meaning: `Each DNSSEC signature has a start date and an end date. The standard forbids using it to confirm that a DNS answer is authentic after the end date (and also before the start date). If signatures are not renewed in time, those who validate them stop accepting them. The standard does not say how early to warn.`},
	},
	`RFC 4035 §4.3 | establish a chain of trust`: {
		PT: Plain{Meaning: `Cadeia de confiança é a sequência de chaves e assinaturas DNSSEC que liga uma chave de partida, em que já se confia, à resposta DNS. No texto, a expressão surge ao definir o estado «bogus»: o sistema que valida acha que devia conseguir montar a cadeia, mas não consegue, por assinaturas inválidas ou dados em falta. Pode ser um ataque, um erro de configuração ou dados corrompidos.`},
		EN: Plain{Meaning: `A chain of trust is the series of DNSSEC keys and signatures linking a starting key that is already trusted to a DNS answer. The phrase appears in the definition of the bogus state: the validating system believes it should be able to build the chain but cannot, because signatures fail or required data is missing. This may be an attack, a configuration error or corrupted data.`},
	},
	`RFC 5321 §5.1 | specifically including a value that will return a CNAME record when queried, lies outside the scope of this Standard`: {
		PT: Plain{Meaning: `O nome indicado num MX tem de devolver pelo menos um endereço IP (registo A ou AAAA) do servidor de correio. Qualquer outra resposta fica fora do que a norma prevê, incluindo expressamente um nome que devolva um alias (CNAME). Alguns sistemas podem tolerá-lo, mas a norma não garante que a entrega funcione.`},
		EN: Plain{Meaning: `The name given in an MX record must return at least one IP address (A or AAAA record) of the mail server. Any other answer is outside what the standard covers, expressly including a name that returns an alias (CNAME). Some systems may tolerate it, but the standard does not guarantee that delivery will work.`},
	},
	`RFC 5321 §5.1 | treated as if it was associated with an implicit MX RR, with a preference of 0`: {
		PT: Plain{Meaning: `Aplica-se quando a procura de registos MX de um nome não devolve nenhum: quem envia trata esse nome como se tivesse um MX com preferência 0 a apontar para ele próprio, e tenta entregar no seu endereço IP. Por isso, não ter MX não quer dizer que o domínio não receba correio.`},
		EN: Plain{Meaning: `This applies when the lookup for a name's MX records returns none: the sender treats the name as if it had an MX record with preference 0 pointing to itself, and tries to deliver to its IP address. So having no MX record does not mean that the domain receives no mail.`},
	},
	`RFC 6376 §3.6.1 | An empty value means that this public key has been revoked`: {
		PT: Plain{Meaning: `No registo DNS que publica uma chave DKIM, a chave pública fica no campo p=. Se esse campo estiver vazio, a chave foi revogada: o dono do domínio retirou-a, e as assinaturas que a indiquem não devem passar a verificação.`},
		EN: Plain{Meaning: `In the DNS record that publishes a DKIM key, the public key is in the p= field. If that field is empty, the key has been revoked: the domain owner has withdrawn it, and signatures that point to it should fail verification.`},
	},
	`RFC 6797 §7.2 | An HSTS Host MUST NOT include the STS header field in HTTP responses conveyed over non-secure transport.`: {
		PT: Plain{Meaning: `O servidor nunca pode incluir o cabeçalho Strict-Transport-Security numa resposta enviada em HTTP simples (sem TLS). Além disso, a mesma secção recomenda redirecionar os pedidos HTTP para HTTPS.`},
		EN: Plain{Meaning: `A server must never include the Strict-Transport-Security header in a plain HTTP response (without TLS). The same section also recommends redirecting HTTP requests to HTTPS.`},
	},
	`RFC 6797 §6.1.1 | The REQUIRED "max-age" directive specifies the number of seconds`: {
		PT: Plain{Meaning: `O cabeçalho HSTS pede ao browser que use só HTTPS com o site. Tem obrigatoriamente o campo max-age: o número de segundos, a contar da receção do cabeçalho, durante os quais o browser mantém essa regra para o site. O valor 0 manda o browser deixar de a aplicar. A frase não fixa um valor mínimo.`},
		EN: Plain{Meaning: `The HSTS header asks the browser to use only HTTPS with the site. It must contain the max-age field: the number of seconds, counted from when the header is received, during which the browser keeps that rule for the site. A value of 0 tells the browser to stop applying it. The sentence sets no minimum value.`},
	},
	`RFC 6811 §2 | Invalid: At least one VRP Covers the Route Prefix, but no VRP Matches it`: {
		PT: Plain{Meaning: `Inválido (Invalid): há pelo menos uma autorização RPKI validada, vinda de um ROA, que abrange o bloco de endereços anunciado, mas nenhuma corresponde ao anúncio. Para corresponder, tem de indicar o mesmo sistema autónomo (AS) de origem e o bloco não pode ser mais específico do que o tamanho máximo autorizado. Pode ser um erro no ROA ou um anúncio não autorizado.`},
		EN: Plain{Meaning: `Invalid: at least one validated RPKI authorisation, taken from a ROA, covers the announced address block, but none matches the announcement. To match, it must name the same origin autonomous system (AS), and the block must not be more specific than the maximum length allowed. The cause may be a mistake in the ROA or an unauthorised announcement.`},
	},
	`RFC 6811 §2 | NotFound: No VRP Covers the Route Prefix`: {
		PT: Plain{Meaning: `Não encontrado (NotFound): nenhuma autorização RPKI validada, vinda de um ROA, abrange o bloco de endereços anunciado. O RPKI não confirma nem contraria a origem do anúncio. Não é o mesmo que inválido, mas também não há essa forma de confirmar quem está autorizado a anunciar o bloco.`},
		EN: Plain{Meaning: `NotFound: no validated RPKI authorisation, taken from a ROA, covers the announced address block. RPKI neither confirms nor contradicts the origin of the announcement. This is not the same as invalid, but it also means this method cannot confirm who is authorised to announce the block.`},
	},
	`RFC 6811 §2 | Valid: At least one VRP Matches the Route Prefix`: {
		PT: Plain{Meaning: `Válido (Valid): pelo menos uma autorização RPKI validada, vinda de um ROA, corresponde ao anúncio. Abrange o bloco de endereços, indica o mesmo sistema autónomo (AS) de origem e permite um bloco com esse tamanho. Confirma só a origem, não o resto do caminho que o tráfego segue.`},
		EN: Plain{Meaning: `Valid: at least one validated RPKI authorisation, taken from a ROA, matches the announcement. It covers the address block, names the same origin autonomous system (AS) and allows a block of that length. It confirms only the origin, not the rest of the path that traffic follows.`},
	},
	`RFC 7208 §3.2 | A domain name MUST NOT have multiple records that would cause an authorization check to select more than one record`: {
		PT: Plain{Meaning: `A norma proíbe que um nome de domínio tenha mais de um registo que a verificação SPF possa escolher; na prática, só pode haver um registo SPF (começado por v=spf1) por nome. Se houver mais do que um, a verificação dá erro permanente e o recetor não obtém uma resposta SPF utilizável.`},
		EN: Plain{Meaning: `The standard forbids a domain name from having more than one record that an SPF check could select; in practice, there may be only one SPF record (starting with v=spf1) per name. If there is more than one, the check ends in a permanent error and the receiver gets no usable SPF answer.`},
	},
	`RFC 7208 §4.6.4 | SPF implementations MUST limit the total number of those terms to 10 during SPF evaluation`: {
		PT: Plain{Meaning: `Quem avalia o SPF, normalmente o servidor que recebe o correio, tem de limitar a 10, no total, os elementos do registo que obrigam a consultar o DNS: include, a, mx, ptr, exists e redirect. Acima disso, tem de devolver erro permanente. Os elementos ip4, ip6 e all não contam. A mesma secção impõe ainda outros limites.`},
		EN: Plain{Meaning: `Whoever evaluates SPF, usually the receiving mail server, must limit to 10 in total the parts of the record that require DNS lookups: include, a, mx, ptr, exists and redirect. Beyond that, it must return a permanent error. The ip4, ip6 and all parts do not count. The same section also sets other limits.`},
	},
	`RFC 7208 §5.1 | The "all" mechanism is a test that always matches`: {
		PT: Plain{Meaning: `O elemento all de um registo SPF aplica-se sempre, a qualquer remetente. Usa-se no fim para dizer o que acontece a quem não foi abrangido antes; o que vier depois é ignorado. O sinal à frente define o resultado: por exemplo, -all dá falha e ~all dá falha suave. Por isso o final do registo é tão importante.`},
		EN: Plain{Meaning: `The all part of an SPF record always matches, for any sender. It is used at the end to say what happens to senders not matched earlier; anything after it is ignored. The sign in front sets the result: for example, -all gives fail and ~all gives softfail. That is why the end of the record matters so much.`},
	},
	`RFC 7208 §5.5 | This mechanism SHOULD NOT be published`: {
		PT: Plain{Meaning: `Fala do elemento ptr do SPF, que tenta autorizar um remetente pelo nome associado ao seu endereço IP (DNS inverso). A norma desaconselha publicá-lo: é lento, menos fiável quando há erros de DNS e sobrecarrega os servidores do DNS inverso. Quem avalia o SPF continua obrigado a suportá-lo.`},
		EN: Plain{Meaning: `This is about the SPF ptr part, which tries to authorise a sender through the name linked to its IP address (reverse DNS). The standard advises against publishing it: it is slow, less reliable when DNS errors occur and puts a heavy load on the reverse DNS servers. Those who evaluate SPF must still support it.`},
	},
	`RFC 7208 §5.6 | These mechanisms test whether <ip> is contained within a given IP network.`: {
		PT: Plain{Meaning: `Os elementos ip4 e ip6 do SPF verificam se o endereço IP de quem está a enviar pertence ao endereço ou bloco de endereços escrito no registo. A norma só define esta comparação com o remetente. Não exige que esses endereços sejam os do site ou dos servidores MX do domínio; comparar com eles é um indício da ferramenta, não uma regra.`},
		EN: Plain{Meaning: `The SPF ip4 and ip6 parts test whether the sending IP address belongs to the address or address block written in the record. The standard only defines this comparison with the sender. It does not require these addresses to be those of the domain's website or MX servers; comparing with them is a hint from the tool, not a rule.`},
	},
	`RFC 7465 §2 | TLS servers MUST NOT select an RC4 cipher suite`: {
		PT: Plain{Meaning: `RC4 é um algoritmo de cifra antigo e com fraquezas. A norma proíbe um servidor TLS de escolher uma suite com RC4 quando o cliente a propõe. A mesma secção diz que os clientes não a podem propor e que, se só propuserem RC4, o servidor tem de terminar a ligação.`},
		EN: Plain{Meaning: `RC4 is an old encryption algorithm with weaknesses. The standard forbids a TLS server from choosing an RC4 suite when a client offers one. The same section says clients must not offer it and, if a client offers only RC4, the server must end the connection attempt.`},
	},
	`RFC 7505 §3 | A domain that advertises a null MX MUST NOT advertise any other MX RR.`: {
		PT: Plain{Meaning: `Um domínio que publica um MX nulo (MX 0 .) não pode publicar mais nenhum registo MX ao mesmo tempo. Se o domínio recebe correio, tem de apagar o MX nulo e manter só os servidores reais.`},
		EN: Plain{Meaning: `A domain that publishes a null MX (MX 0 .) must not publish any other MX record alongside it. If the domain receives mail, remove the null MX and keep only the real servers.`},
	},
	`RFC 7505 §4.2 | mail systems SHOULD NOT publish a null MX record for domains that they use in RFC5321.MailFrom or RFC5322.From addresses`: {
		PT: Plain{Meaning: `A norma desaconselha publicar um MX nulo em domínios que aparecem como remetente de mensagens enviadas, porque muitos servidores recetores verificam se o domínio de origem aceita correio (por exemplo para devoluções).`},
		EN: Plain{Meaning: `The standard advises against publishing a null MX on domains used as sender addresses, because many receiving servers check whether the sender domain can receive mail (for example for bounces).`},
	},
	`RFC 7505 | formalizes the existing mechanism by which a domain announces that it accepts no mail`: {
		PT: Plain{Meaning: `Fala do MX nulo: um registo MX especial com que o domínio declara que não aceita correio. A norma formaliza essa forma de o anunciar, sem ser preciso ter um servidor de correio. Consiste num único MX com preferência 0 a apontar para um ponto, sem mais nenhum MX. Assim, as tentativas de entrega falham logo.`},
		EN: Plain{Meaning: `This is about the null MX: a special MX record by which a domain declares that it accepts no mail. The standard formalises this way of announcing it, with no need to run a mail server. It is a single MX record with preference 0 pointing to a dot, with no other MX record. Delivery attempts then fail at once.`},
	},
	`RFC 7568 §3 | SSLv3 MUST NOT be used`: {
		PT: Plain{Meaning: `SSLv3 é uma versão muito antiga do protocolo que veio a dar lugar ao TLS, e é considerada insegura. A norma proíbe o seu uso. A mesma secção proíbe também que uma ligação que começa numa versão TLS acabe negociada em SSLv3.`},
		EN: Plain{Meaning: `SSLv3 is a very old version of the protocol later replaced by TLS, and it is considered insecure. The standard forbids using it. The same section also forbids a connection that starts from any TLS version from being negotiated down to SSLv3.`},
	},
	`RFC 7672 §3.1 | we RECOMMEND the use of "DANE-EE(3) SPKI(1) SHA2-256(1)"`: {
		PT: Plain{Meaning: `Para o correio entre servidores, os autores recomendam registos TLSA com os valores 3 1 1: identificam o próprio certificado do servidor (3), através da sua chave pública (1), resumida com SHA-256 (1). É uma recomendação, não uma obrigação. Como segunda escolha, a mesma frase indica 2 0 1, que fixa o certificado completo de uma autoridade emissora.`},
		EN: Plain{Meaning: `For mail between servers, the authors recommend TLSA records with the values 3 1 1: they identify the server's own certificate (3) by its public key (1), hashed with SHA-256 (1). This is a recommendation, not an obligation. As a second choice, the same sentence gives 2 0 1, which pins the whole certificate of an issuing authority.`},
	},
	`RFC 7672 §3.1.1 | Authentication via certificate usage DANE-EE(3) TLSA records involves simply checking that the server's leaf certificate matches the TLSA record`: {
		PT: Plain{Meaning: `Vale só para registos TLSA do tipo DANE-EE (primeiro número 3). Para autenticar o servidor, basta confirmar que o certificado do próprio servidor corresponde ao registo. Segundo a mesma secção, nesse caso ignoram-se os nomes escritos no certificado e a sua data de fim. Registos do tipo DANE-TA (2) têm outras regras.`},
		EN: Plain{Meaning: `This applies only to TLSA records of the DANE-EE type (first number 3). To authenticate the server, it is enough to check that the server's own certificate matches the record. According to the same section, the names in the certificate and its expiry date are then ignored. Records of the DANE-TA type (2) follow other rules.`},
	},
	`RFC 8301 §3.2 | MUST NOT consider signatures using RSA keys of less than 1024 bits as valid signatures`: {
		PT: Plain{Meaning: `Esta regra é para quem verifica assinaturas DKIM, normalmente o sistema que recebe o correio: a norma proíbe-o de aceitar como válida uma assinatura feita com uma chave RSA de menos de 1024 bits. Na prática, correio assinado com uma chave tão curta não conta com uma assinatura DKIM válida.`},
		EN: Plain{Meaning: `This rule is for those who verify DKIM signatures, usually the receiving mail system: the standard forbids them from accepting as valid a signature made with an RSA key shorter than 1024 bits. In practice, mail signed with such a short key has no valid DKIM signature from it.`},
	},
	`RFC 8301 §3.2 | Signers SHOULD use RSA keys of at least 2048 bits`: {
		PT: Plain{Meaning: `Esta recomendação é para quem assina o correio com DKIM: as chaves RSA devem ter pelo menos 2048 bits, salvo razão justificada. Na mesma secção, o mínimo obrigatório para quem assina é 1024 bits. Chaves mais curtas são mais fáceis de quebrar, o que permitiria falsificar assinaturas.`},
		EN: Plain{Meaning: `This recommendation is for those who sign mail with DKIM: RSA keys should be at least 2048 bits, unless there is a justified reason otherwise. In the same section, the mandatory minimum for signers is 1024 bits. Shorter keys are easier to break, which would let someone forge signatures.`},
	},
	`RFC 8460 §3 | records that do not begin with "v=TLSRPTv1;" are discarded`: {
		PT: Plain{Meaning: `Trata dos registos TXT que pedem relatórios sobre falhas de TLS no correio. Se o DNS devolver vários nesse nome, quem envia põe de parte os que não começam por v=TLSRPTv1; e, segundo a frase seguinte, se não sobrar exatamente um, tem de considerar que o domínio não usa TLS-RPT. Um registo mal escrito ou repetido pode, assim, impedir os relatórios.`},
		EN: Plain{Meaning: `This is about the TXT records that ask for reports on TLS failures in mail. If DNS returns several at that name, the sender drops those that do not begin with v=TLSRPTv1; and, per the next sentence, if the number left is not exactly one, it must assume the domain does not use TLS-RPT. A badly written or duplicated record can therefore stop the reports.`},
	},
	`RFC 8461 | is a mechanism enabling mail service providers (SPs) to declare their ability to receive Transport Layer Security (TLS) secure SMTP connections`: {
		PT: Plain{Meaning: `Descreve o MTA-STS: um mecanismo com que o responsável pelo correio de um domínio declara que consegue receber ligações SMTP protegidas com TLS. O resumo da norma continua: permite também indicar se os servidores que enviam devem recusar entregar a servidores de correio sem TLS com certificado de confiança. Só tem efeito em quem envia e aplica o MTA-STS.`},
		EN: Plain{Meaning: `This describes MTA-STS: a mechanism by which whoever runs a domain's mail declares that it can receive SMTP connections protected with TLS. The summary goes on: it can also say whether sending servers should refuse to deliver to mail servers that do not offer TLS with a trusted certificate. It only has an effect on senders that apply MTA-STS.`},
	},
	`RFC 8461 §3.2 | maximum value of 31557600`: {
		PT: Plain{Meaning: `O campo max_age da política MTA-STS não pode ultrapassar 31 557 600 segundos (cerca de um ano). Valores acima do máximo violam a especificação e podem fazer os remetentes rejeitar ou limitar a política.`},
		EN: Plain{Meaning: `The max_age field of an MTA-STS policy must not exceed 31,557,600 seconds (about one year). Higher values violate the specification and may cause senders to reject or clamp the policy.`},
	},
	`RFC 8461 §3.2 | it is expected that this value typically be in the range of weeks or greater`: {
		PT: Plain{Meaning: `Fala do max_age da política MTA-STS: o tempo máximo, em segundos, durante o qual a política vale na memória de quem envia. Para reduzir o risco de ataques quando a política é renovada, a norma prevê que o valor seja normalmente de semanas ou mais. É uma expectativa, não uma obrigação, e a frase não fixa um mínimo.`},
		EN: Plain{Meaning: `This is about max_age in the MTA-STS policy: the maximum time, in seconds, that a sender may keep using its stored copy of the policy. To reduce the risk of attacks when the policy is refreshed, the standard expects the value to be typically weeks or more. It is an expectation, not an obligation, and the sentence sets no minimum.`},
	},
	`RFC 8461 §3.3 | HTTP 3xx redirects MUST NOT be followed`: {
		PT: Plain{Meaning: `Quando um servidor que envia correio vai buscar a política MTA-STS por HTTPS, a norma proíbe-o de seguir redirecionamentos (respostas HTTP 3xx). Por isso, a política tem de ser entregue diretamente no endereço previsto. Se estiver atrás de um redirecionamento, não é obtida por essa via.`},
		EN: Plain{Meaning: `When a sending mail server fetches the MTA-STS policy over HTTPS, the standard forbids it from following redirects (HTTP 3xx responses). So the policy must be served directly at the expected address. If it sits behind a redirect, it cannot be obtained that way.`},
	},
	`RFC 8461 §4.2 | The certificate presented by the receiving MTA MUST not be expired and MUST chain to a root CA that is trusted by the Sending MTA`: {
		PT: Plain{Meaning: `Regra do MTA-STS: para passar a validação, o certificado do servidor que recebe o correio não pode estar expirado e tem de ligar a uma autoridade raiz em que o servidor que envia confia. A secção exige também que inclua o nome do servidor. O efeito de uma falha depende do modo da política; não é uma regra para todo o correio com TLS.`},
		EN: Plain{Meaning: `An MTA-STS rule: to pass validation, the certificate of the receiving mail server must not be expired and must chain to a root authority that the sending server trusts. The section also requires it to contain the server's name. What happens on failure depends on the policy mode; this is not a rule for all mail sent over TLS.`},
	},
	`RFC 8461 §5 | In this mode, Sending MTAs MUST NOT deliver the message to hosts that fail MX matching or certificate validation or that do not support STARTTLS`: {
		PT: Plain{Meaning: `Aplica-se ao modo enforce, em servidores que enviam correio e respeitam o MTA-STS, com uma política válida: não podem entregar a um servidor que não conste da política, cujo certificado falhe a validação ou que não suporte STARTTLS. Noutros modos, esta proibição não se aplica. Por isso, um erro na política ou no servidor pode atrasar ou impedir a entrega.`},
		EN: Plain{Meaning: `This applies in enforce mode, to sending mail servers that honour MTA-STS and hold a valid policy: they must not deliver to a server that the policy does not list, whose certificate fails validation or that does not support STARTTLS. In other modes this ban does not apply. So a mistake in the policy or on the server can delay or prevent delivery.`},
	},
	`RFC 8659 | allows a DNS domain name holder to specify one or more Certification Authorities (CAs) authorized to issue certificates for that domain name`: {
		PT: Plain{Meaning: `Descreve o registo CAA: o titular de um domínio pode usar o DNS para indicar que autoridades de certificação (CA) estão autorizadas a emitir certificados para esse domínio. Destina-se a ser cumprido pelas CA na emissão e reduz o risco de um certificado ser emitido por engano. Não é uma regra para os browsers validarem certificados já emitidos.`},
		EN: Plain{Meaning: `This describes the CAA record: a domain holder can use DNS to say which certificate authorities (CAs) are authorised to issue certificates for that domain. CAs are meant to follow it when issuing, which reduces the risk of a certificate being issued by mistake. It is not a rule for browsers to use when checking certificates already issued.`},
	},
	`RFC 8659 §3 | If the Relevant RRset for an FQDN or Wildcard Domain Name contains no Property Tags that restrict issuance (for instance, if it contains only iodef Property Tags or only Property Tags unrecognized by the CA), CAA does not restrict issuance.`: {
		PT: Plain{Meaning: `A frase é condicional: se o conjunto de registos CAA que se aplica ao nome não tiver nenhuma propriedade que restrinja a emissão, o CAA não limita que autoridades podem emitir. É o caso, por exemplo, de só haver iodef (contacto para avisos) ou só propriedades que a autoridade não reconhece. Ter registos CAA não basta; têm de incluir uma restrição.`},
		EN: Plain{Meaning: `The sentence is conditional: if the set of CAA records that applies to a name has no property that restricts issuance, CAA does not limit which authorities may issue. This is the case, for example, when there is only iodef (a contact for reports) or only properties the authority does not recognise. Having CAA records is not enough; they must include a restriction.`},
	},
	`RFC 8659 §4.1 | A CA MUST NOT issue certificates for any FQDN if the Relevant RRset for that FQDN contains a CAA critical Property for an unknown or unsupported Property Tag`: {
		PT: Plain{Meaning: `Se um registo CAA tiver a flag crítica ativa (128) numa propriedade que a autoridade de certificação não reconhece, nenhuma CA pode emitir certificados para esse domínio.`},
		EN: Plain{Meaning: `If a CAA record sets the critical flag (128) on a property tag that the CA does not recognise, no CA may issue certificates for that domain.`},
	},
	`RFC 8659 §4.2 | An issue Property Tag where the issue-value does not match the ABNF grammar MUST be treated the same as one specifying an empty issuer-domain-name.`: {
		PT: Plain{Meaning: `Quando o valor de um registo CAA issue não segue a sintaxe da norma, a autoridade de certificação tem de o tratar como um valor vazio, ou seja, como se não autorizasse ninguém.`},
		EN: Plain{Meaning: `When the value of a CAA issue record does not match the standard grammar, the CA must treat it like an empty issuer name — meaning no CA is authorised.`},
	},
	`RFC 8659 §4.2 | nocerts.example.com CAA 0 issue ";"`: {
		PT: Plain{Meaning: `É um exemplo da norma: no nome nocerts.example.com, a propriedade issue com o valor «;», sem indicar nenhuma autoridade, pede que nenhuma emita certificados para esse nome. As autorizações somam-se: se outra linha issue indicar uma autoridade, essa fica autorizada. Para certificados wildcard (que abrangem vários subdomínios), linhas issuewild, se existirem, têm prioridade.`},
		EN: Plain{Meaning: `An example from the standard: for the name nocerts.example.com, the issue property with the value ";", naming no authority, asks that none issue certificates for that name. Authorisations add up: if another issue line names an authority, that one is allowed. For wildcard certificates (covering many subdomains), issuewild lines, if present, take priority.`},
	},
	`RFC 8659 §4.4 | The iodef Property specifies a means of reporting certificate issue requests`: {
		PT: Plain{Meaning: `A propriedade iodef de um registo CAA indica um meio de contacto (endereço de correio ou serviço web) para comunicar pedidos de certificado, ou certificados emitidos, que violem a política de segurança da autoridade ou do titular do nome. Ajuda o responsável a saber de situações suspeitas. A frase não garante que todas as autoridades enviem esses avisos.`},
		EN: Plain{Meaning: `The iodef property of a CAA record gives a means of contact (an email address or web service) for reporting certificate requests, or issued certificates, that violate the security policy of the authority or of the name holder. It helps the owner learn about suspicious cases. The sentence does not guarantee that every authority sends such reports.`},
	},
	`RFC 8996 §4 | TLS 1.0 MUST NOT be used`: {
		PT: Plain{Meaning: `A norma proíbe usar o TLS 1.0, uma versão antiga do protocolo que protege ligações. A mesma secção proíbe que uma ligação iniciada com qualquer versão de TLS acabe negociada em TLS 1.0. Um servidor que ainda o aceita permite ligações com proteção desatualizada.`},
		EN: Plain{Meaning: `The standard forbids using TLS 1.0, an old version of the protocol that protects connections. The same section forbids a connection started from any TLS version from being negotiated as TLS 1.0. A server that still accepts it allows connections with outdated protection.`},
	},
	`RFC 8996 §5 | TLS 1.1 MUST NOT be used`: {
		PT: Plain{Meaning: `A norma proíbe usar o TLS 1.1, uma versão antiga do protocolo que protege ligações. A mesma secção proíbe que uma ligação iniciada com qualquer versão de TLS acabe negociada em TLS 1.1. Um servidor que ainda o aceita permite ligações com proteção desatualizada.`},
		EN: Plain{Meaning: `The standard forbids using TLS 1.1, an old version of the protocol that protects connections. The same section forbids a connection started from any TLS version from being negotiated as TLS 1.1. A server that still accepts it allows connections with outdated protection.`},
	},
	`RFC 9325 §3.1.1 | Implementations MUST support TLS 1.2`: {
		PT: Plain{Meaning: `Nas recomendações atuais de uso seguro de TLS, o software e os serviços abrangidos são obrigados pela norma a suportar TLS 1.2. Segundo a explicação dada, bem configurado continua a ser seguro e muitos sistemas ainda dependem dele. A obrigação não dispensa as restantes recomendações sobre como o configurar.`},
		EN: Plain{Meaning: `In the current recommendations for using TLS safely, the standard requires implementations to support TLS 1.2. The reason given is that, when well configured, it is still safe and many systems still depend on it. This requirement does not remove the other recommendations on how to configure it.`},
	},
	`RFC 9325 §3.1.1 | Implementations SHOULD support TLS 1.3`: {
		PT: Plain{Meaning: `A norma recomenda suportar o TLS 1.3, a versão mais recente descrita no documento, salvo razão justificada para não o fazer. A frase continua: se for suportado, é obrigatório preferi-lo às versões anteriores. O TLS 1.3 resolve muitos dos problemas de segurança do TLS 1.2.`},
		EN: Plain{Meaning: `The standard recommends supporting TLS 1.3, the newest version covered by the document, unless there is a justified reason not to. The sentence continues: if it is supported, it must be preferred over earlier versions. TLS 1.3 fixes many of the security problems of TLS 1.2.`},
	},
	`RFC 9325 §4.1 | MUST NOT negotiate the cipher suites with NULL encryption`: {
		PT: Plain{Meaning: `As suites NULL são combinações de algoritmos TLS que não cifram o conteúdo. A norma proíbe negociá-las numa ligação: quem tiver acesso à rede pode ler tudo o que é trocado. O documento não proíbe o software de as incluir, por exemplo para testes. Esta frase trata só das suites NULL; outras suites fracas têm regras próprias.`},
		EN: Plain{Meaning: `NULL suites are TLS algorithm combinations that do not encrypt the content. The standard forbids negotiating them for a connection: anyone with access to the network can read everything exchanged. The document does not stop software from including them, for example for testing. This sentence covers only NULL suites; other weak suites have their own rules.`},
	},
	`RFC 9525 §1.5 | DNS-ID: A subjectAltName entry of type dNSName`: {
		PT: Plain{Meaning: `Define o termo DNS-ID: um nome de domínio escrito no campo do certificado chamado subjectAltName, na entrada do tipo dNSName. É com estes nomes que o cliente confirma se o certificado do servidor vale para o domínio a que se quer ligar. A mesma norma diz que não se deve procurar o nome no antigo campo Common Name.`},
		EN: Plain{Meaning: `This defines the term DNS-ID: a domain name written in the certificate field called subjectAltName, in an entry of type dNSName. A client uses these names to check whether the server's certificate is valid for the domain it wants to reach. The same standard says not to look for the name in the old Common Name field.`},
	},
	`RFC 9904 §1.2 | it is recommended that algorithms that have been downgraded to NOT RECOMMENDED or lower not be used by authoritative nameservers and DNSSEC signers to create new DNSKEYs`: {
		PT: Plain{Meaning: `Quando um algoritmo DNSSEC baixa para NOT RECOMMENDED (não recomendado) ou pior, recomenda-se que os servidores DNS autoritativos e quem assina zonas não o usem para criar chaves novas, para o seu uso ir diminuindo. A frase não dá a lista de algoritmos nem trata a validação. O estado atual de cada um está no registo da IANA.`},
		EN: Plain{Meaning: `When a DNSSEC algorithm is downgraded to NOT RECOMMENDED or lower, it is recommended that authoritative DNS servers and zone signers do not use it to create new keys, so that its use decreases over time. The sentence does not list the algorithms and does not cover validation. The current status of each one is in the IANA registry.`},
	},
	`RFC 9989 §4.10.1 | The DMARC Policy Record to be applied to an email message will be the record found at any of the following locations`: {
		PT: Plain{Meaning: `A política DMARC aplicada a uma mensagem é procurada, por esta ordem: no domínio do endereço From visível; no domínio principal da organização desse nome; no sufixo público acima (como uma terminação gerida por um registo). A norma descreve como fazer essa procura. Assim, um subdomínio sem registo próprio pode herdar a política de um domínio acima.`},
		EN: Plain{Meaning: `The DMARC policy applied to a message is looked for, in this order: at the domain of the visible From address; at the main domain of the organisation for that name; at the public suffix above it (such as an ending run by a registry). The standard describes how to search. So a subdomain with no record of its own can inherit the policy of a domain above it.`},
	},
	`RFC 9989 §4.7 | A request that the actor performing the DMARC validation check not apply the policy`: {
		PT: Plain{Meaning: `Descreve a etiqueta t=y (modo de teste): o dono do domínio pede a quem verifica o DMARC que não aplique a política tal como está. Segundo o resto do texto, espera que se aplique um nível abaixo: reject passa a quarantine, e quarantine passa a none. Podem ainda aplicar-se regras especiais de tratamento. É um pedido, e não tem efeito numa política none.`},
		EN: Plain{Meaning: `This describes the t=y tag (test mode): the domain owner asks whoever checks DMARC not to apply the policy as written. The rest of the text says the owner expects one level lower: reject becomes quarantine, and quarantine becomes none. Special handling rules may also apply. It is a request, and it has no effect on a none policy.`},
	},
	`RFC 9989 §4.7 | none: The Domain Owner offers no expression of preference`: {
		PT: Plain{Meaning: `Com o valor none, o dono do domínio não manifesta qualquer preferência sobre o que fazer ao correio que usa o seu domínio e falha a verificação DMARC. Não pede que esse correio seja tratado como suspeito nem recusado. Por si só, o DMARC não pede então proteção contra essas mensagens; o recetor pode aplicar outros filtros.`},
		EN: Plain{Meaning: `With the value none, the domain owner states no preference about what to do with mail that uses its domain and fails the DMARC check. It does not ask for that mail to be treated as suspicious or rejected. So DMARC on its own asks for no protection against those messages; the receiver may still apply other filters.`},
	},
	`RFC 9989 §4.7 | quarantine: The Domain Owner considers such mail to be suspicious`: {
		PT: Plain{Meaning: `Com o valor quarantine, o dono do domínio diz que considera suspeito o correio que usa o seu domínio e falha a verificação DMARC. A mensagem pode ser legítima, mas a falha é motivo de grande preocupação. É uma indicação de preferência a quem recebe; a frase não define uma ação concreta, como enviar para a pasta de lixo.`},
		EN: Plain{Meaning: `With the value quarantine, the domain owner says it considers suspicious any mail that uses its domain and fails the DMARC check. The message may be genuine, but the failure is a significant concern. It states a preference to the receiver; the sentence does not set a specific action, such as moving the message to the junk folder.`},
	},
	`RFC 9989 §4.7 | rua: Addresses to which aggregate feedback reports are to be sent`: {
		PT: Plain{Meaning: `A etiqueta rua indica os endereços para onde devem ir os relatórios agregados: resumos sobre o correio que usa o domínio e os resultados das verificações. É opcional. Se existir, o dono está a pedir esses relatórios aos recetores; se faltar, a norma proíbe-os de os gerar para o domínio. São úteis para detetar abusos e remetentes legítimos mal configurados.`},
		EN: Plain{Meaning: `The rua tag gives the addresses where aggregate reports should be sent: summaries of mail using the domain and the results of the checks. It is optional. If present, the owner is asking receivers for these reports; if absent, the standard forbids them from generating such reports for the domain. They help to spot abuse and badly configured legitimate senders.`},
	},
	`RFC 9989 §A.6 | Operational experience showed that the "pct" tag was usually not accurately applied`: {
		PT: Plain{Meaning: `A etiqueta pct servia para pedir que a política DMARC mais exigente se aplicasse só a uma percentagem das mensagens que falhavam. A frase continua: a experiência mostrou que, em geral, não era aplicada com rigor, exceto com os valores 0 ou 100 (o valor por omissão). Por isso, esta versão da norma retirou pct e criou a etiqueta t, para indicar teste.`},
		EN: Plain{Meaning: `The pct tag was used to ask for the stricter DMARC policy to apply to only a percentage of failing messages. The sentence goes on: experience showed it was usually not applied accurately, unless the value was 0 or 100 (the default). So this version of the standard removed pct and introduced the t tag to signal testing.`},
	},
	`RIPE NCC, RIPEstat Data API (network-info, maxmind-geo-lite) | `: {
		PT: Plain{Meaning: `Documentação da interface de dados pública do RIPEstat, um serviço do RIPE NCC. Dela a ferramenta usa duas consultas: network-info, que dá o bloco de endereços que contém um IP e os sistemas autónomos (AS) que o anunciam, e maxmind-geo-lite, que dá uma localização segundo a base GeoLite2 da MaxMind. A localização é aproximada e não mostra onde os dados são guardados.`},
		EN: Plain{Meaning: `Documentation of the public data interface of RIPEstat, a service of the RIPE NCC. The tool uses two of its queries: network-info, which gives the address block containing an IP and the autonomous systems (AS) announcing it, and maxmind-geo-lite, which gives a location from MaxMind's GeoLite2 database. The location is approximate and does not show where data is stored.`},
	},
	`RIPE NCC, RIPEstat Data API, rpki-validation | `: {
		PT: Plain{Meaning: `Documentação da consulta rpki-validation do RIPEstat: recebe um sistema autónomo (AS) e um bloco de endereços e devolve o estado RPKI dessa combinação. Os estados são válido, inválido por o AS ser outro, inválido por o bloco exceder o tamanho máximo autorizado, ou desconhecido por não haver ROA. A ferramenta usa essa resposta; depende, por isso, deste serviço externo.`},
		EN: Plain{Meaning: `Documentation of the RIPEstat rpki-validation query: it takes an autonomous system (AS) and an address block and returns the RPKI state of that pair. The states are valid, invalid because the AS differs, invalid because the block exceeds the maximum length allowed, or unknown because there is no ROA. The tool uses this answer, so it depends on this external service.`},
	},
	`W3C, Content Security Policy Level 3, introdução | mitigate the risk of script injection`: {
		PT: Plain{Meaning: `A CSP é um cabeçalho com que um site limita o que o browser pode carregar e executar. A expressão vem de um exemplo da introdução (parte não normativa): ao permitir scripts só de uma origem de confiança, reduz-se o risco de injeção de scripts. A mesma introdução avisa que a CSP é uma camada extra de defesa e não substitui validar os dados recebidos e codificar o que se mostra.`},
		EN: Plain{Meaning: `CSP is a header with which a site limits what the browser may load and run. The phrase comes from an example in the introduction (a non-normative part): allowing scripts from only one trusted source reduces the risk of script injection. The same introduction warns that CSP is an extra layer of defence and does not replace validating input and encoding output.`},
	},
	`RFC 9905 §2 | MUST NOT be used when creating DNSKEY and RRSIG records`: {
		PT: Plain{Meaning: `A frase completa refere-se aos algoritmos RSASHA1 e RSASHA1-NSEC3-SHA1: a norma proíbe usá-los para criar chaves e assinaturas DNSSEC. A mesma secção pede a quem opera servidores que validam que os trate como não suportados: se não houver outro algoritmo aceite, a resposta passa a contar como sem proteção DNSSEC.`},
		EN: Plain{Meaning: `The full sentence is about the RSASHA1 and RSASHA1-NSEC3-SHA1 algorithms: the standard forbids using them to create DNSSEC keys and signatures. The same section tells operators of validating resolvers to treat them as unsupported: if no other accepted algorithm is available, the answer counts as having no DNSSEC protection.`},
	},
	`RFC 9905 §2 | MUST NOT be used when creating DS records`: {
		PT: Plain{Meaning: `A frase completa refere-se aos mesmos dois algoritmos, RSASHA1 e RSASHA1-NSEC3-SHA1: não se podem criar com eles registos DS, os registos na zona acima que confirmam a chave do domínio. Quem valida deve tratar esses registos DS como se não dessem proteção. O digest SHA-1 do DS é tratado à parte, no registo da IANA, que também o proíbe.`},
		EN: Plain{Meaning: `The full sentence is about the same two algorithms, RSASHA1 and RSASHA1-NSEC3-SHA1: DS records, the records in the parent zone that vouch for the domain key, must not be created with them. Validating operators must treat such DS records as giving no protection. The SHA-1 digest of a DS is covered separately by the IANA registry, which also forbids it.`},
	},
	`RFC 8659 §3 | The search for a CAA RRset climbs the DNS name tree from the specified label up to, but not including, the DNS root`: {
		PT: Plain{Meaning: `Quando uma autoridade de certificação procura registos CAA, começa no nome pedido e vai subindo, retirando uma parte de cada vez, até encontrar um conjunto de registos CAA. Não consulta a raiz do DNS. O primeiro conjunto encontrado é o que vale, mesmo que esteja num nome acima do seu domínio.`},
		EN: Plain{Meaning: `When a certificate authority looks for CAA records, it starts at the requested name and climbs, removing one label at a time, until it finds a set of CAA records. It does not query the DNS root. The first set found is the one that applies, even if it sits on a name above your domain.`},
	},
	`RFC 8659 §4.3 | each issuewild Property takes precedence over each issue Property`: {
		PT: Plain{Meaning: `Vale para certificados wildcard, que abrangem todos os subdomínios de um nível (por exemplo *.exemplo.pt). Se existir pelo menos uma linha issuewild, são essas linhas que contam para esses certificados e as linhas issue são ignoradas. Para os certificados de um nome concreto, é o contrário: as linhas issuewild são ignoradas.`},
		EN: Plain{Meaning: `This is about wildcard certificates, which cover every subdomain of one level (for example *.example.com). If there is at least one issuewild line, those lines count for such certificates and the issue lines are ignored. For certificates for a specific name it is the other way round: issuewild lines are ignored.`},
	},
	`RFC 9325 §4.1 | MUST NOT negotiate cipher suites offering less than 112 bits of security`: {
		PT: Plain{Meaning: `A norma proíbe negociar suites com menos de 112 bits de segurança, o que inclui as cifras de exportação, enfraquecidas de propósito (40 ou 56 bits). Bits de segurança é uma medida do esforço necessário para quebrar a proteção. Esta proibição não abrange o que vale 112 bits ou mais; para isso há outra regra, mais branda.`},
		EN: Plain{Meaning: `The standard forbids negotiating suites with less than 112 bits of security, which includes the deliberately weakened export ciphers (40 or 56 bits). Bits of security measure the effort needed to break the protection. This ban does not cover anything worth 112 bits or more; a separate, softer rule covers that.`},
	},
	`RFC 9325 §4.1 | SHOULD NOT negotiate cipher suites that use algorithms offering less than 128 bits of security`: {
		PT: Plain{Meaning: `A norma aconselha a não negociar suites com algoritmos de menos de 128 bits de segurança, salvo razão justificada. O texto a seguir diz que, entre 112 e 128 bits, ainda não são consideradas fracas, mas deverão ter pouco tempo de vida útil. Dá o 3DES como exemplo: apesar de a chave ter 168 bits, vale na prática 112.`},
		EN: Plain{Meaning: `The standard advises against negotiating suites whose algorithms give less than 128 bits of security, unless there is a justified reason. The text that follows says that between 112 and 128 bits they are not yet considered weak, but their useful life is expected to be short. It gives 3DES as an example: although the key has 168 bits, in practice it is worth 112.`},
	},
	`RFC 5280 §6.1 | path validation process verifies, among other things, that a prospective certification path`: {
		PT: Plain{Meaning: `Para confiar num certificado, o cliente verifica uma cadeia: do certificado do servidor até uma autoridade em que já confia. A norma descreve o que essa verificação confirma, entre outras coisas: que cada certificado foi emitido pelo anterior da cadeia, que a cadeia começa numa autoridade de confiança e que os certificados estavam dentro do prazo. A frase citada só introduz essa lista.`},
		EN: Plain{Meaning: `To trust a certificate, a client checks a chain: from the server certificate up to an authority it already trusts. The standard describes what this check confirms, among other things: that each certificate was issued by the previous one in the chain, that the chain starts at a trusted authority and that the certificates were within their validity. The quoted sentence only introduces that list.`},
	},
	`RFC 5280 §6.1.3 | The certificate validity period includes the current time`: {
		PT: Plain{Meaning: `É uma das condições que a verificação da cadeia confirma para cada certificado: o momento atual tem de estar dentro do prazo de validade. Um certificado expirado, ou que ainda não começou, falha essa verificação.`},
		EN: Plain{Meaning: `This is one of the conditions the chain check confirms for each certificate: the current time must fall within its validity period. A certificate that has expired, or has not started yet, fails the check.`},
	},
	`RFC 5280 §4.1.2.5 | The validity period for a certificate is the period of time from notBefore through notAfter, inclusive`: {
		PT: Plain{Meaning: `O prazo de um certificado vai da data de início (notBefore) à data de fim (notAfter), e as duas contam. Por isso a duração total é a diferença entre as duas datas mais um segundo.`},
		EN: Plain{Meaning: `A certificate is valid from its start date (notBefore) to its end date (notAfter), and both count. So its total length is the difference between the two dates plus one second.`},
	},
	`RFC 7672 §2.2 | DNSSEC-validated TLSA records MUST NOT be published for servers that do not support TLS.`: {
		PT: Plain{Meaning: `Um servidor de correio que não suporta TLS (STARTTLS) não pode publicar registos TLSA assinados com DNSSEC, porque quem envia via DANE exige ligação cifrada e falha a entrega.`},
		EN: Plain{Meaning: `A mail server that does not support TLS (STARTTLS) must not publish DNSSEC-validated TLSA records, because DANE senders require an encrypted connection and will reject delivery.`},
	},
	`RFC 7672 §2.2 | Any connection to the MTA MUST employ TLS encryption and MUST authenticate the SMTP server`: {
		PT: Plain{Meaning: `Vale para servidores que enviam correio e aplicam DANE, quando o destino tem registos TLSA confirmados por DNSSEC e pelo menos um deles é utilizável: a ligação é obrigatoriamente cifrada e o servidor de destino tem de ser confirmado com esses registos. Sem registos TLSA confirmados por DNSSEC, esta regra não se aplica.`},
		EN: Plain{Meaning: `This applies to sending mail servers that use DANE, when the destination has TLSA records authenticated by DNSSEC and at least one of them is usable: the connection must be encrypted and the destination server must be authenticated with those records. With no TLSA records authenticated by DNSSEC, the rule does not apply.`},
	},
	`RFC 8460 §1 | this document defines a mechanism for sending domains to report on failures`: {
		PT: Plain{Meaning: `Apresenta o TLS-RPT: uma forma de os domínios que enviam correio comunicarem ao domínio de destino as falhas que encontraram ao tentar entregar, por exemplo ao negociar a ligação cifrada. Serve para o destino ficar a saber de problemas, ou de tentativas de enfraquecer a proteção, que de outra forma não veria. O mecanismo não protege a ligação por si só.`},
		EN: Plain{Meaning: `This introduces TLS-RPT: a way for sending domains to tell the destination domain about the failures they met when trying to deliver, for example while setting up the encrypted connection. It lets the destination learn of problems, or of attempts to weaken protection, that it would not otherwise see. The mechanism does not protect the connection by itself.`},
	},
	`RFC 7672 §1.3.3 | sending MTAs are rarely configured with a comprehensive list of trusted CAs`: {
		PT: Plain{Meaning: `É a explicação dada pela norma do DANE sobre o correio sem DANE: como há pouca oportunidade para confirmar certificados entre servidores de correio, quem envia raramente tem uma lista completa de autoridades de certificação de confiança. O texto continua dizendo que muitos servidores usam certificados autoassinados ou de uma autoridade privada. Descreve a prática; não é uma regra.`},
		EN: Plain{Meaning: `This is the explanation the DANE standard gives about mail without DANE: since there is little opportunity to authenticate certificates between mail servers, senders rarely have a full list of trusted certificate authorities. The text goes on to say that many servers use self-signed certificates or ones from a private authority. It describes practice; it is not a rule.`},
	},
}
