package catalog

// glossary defines the words of the reports. See glossary.go for how terms are matched.
var glossary = []glossaryEntry{
	{
		PT: Term{Name: "DNS", Definition: "O sistema que traduz nomes de domínio em endereços e guarda outras informações públicas sobre o domínio."},
		EN: Term{Name: "DNS", Definition: "The system that turns domain names into addresses and holds other public information about a domain."},
	},
	{
		PT:        Term{Name: "Registo DNS", Definition: "Uma entrada publicada no DNS sobre um nome, como o endereço de um servidor ou uma regra de correio."},
		EN:        Term{Name: "DNS record", Definition: "An entry published in the DNS about a name, such as the address of a server or a mail rule."},
		AliasesPT: []string{"registos DNS", "registo TXT", "registos TXT", "registo MX", "registos MX", "registo CAA", "registos CAA", "registo TLSA", "registos TLSA"},
		AliasesEN: []string{"DNS records", "TXT record", "TXT records", "MX record", "MX records", "CAA record", "CAA records", "TLSA record", "TLSA records"},
	},
	{
		PT: Term{Name: "TXT", Definition: "Um tipo de registo DNS com texto livre, usado para publicar regras que outros sistemas leem."},
		EN: Term{Name: "TXT", Definition: "A type of DNS record holding free text, used to publish rules that other systems read."},
	},
	{
		PT: Term{Name: "AAAA", Definition: "O registo DNS que dá o endereço IPv6 de um nome. O registo chamado A faz o mesmo para o endereço IPv4."},
		EN: Term{Name: "AAAA", Definition: "The DNS record that gives the IPv6 address of a name. The record called A does the same for the IPv4 address."},
	},
	{
		PT: Term{Name: "CNAME", Definition: "Um registo DNS que faz de um nome um alias (outro nome) para um segundo nome."},
		EN: Term{Name: "CNAME", Definition: "A DNS record that makes one name an alias of a second name."},
	},
	{
		PT: Term{Name: "TTL", Definition: "O tempo durante o qual uma resposta do DNS pode ser guardada em memória antes de ser pedida de novo."},
		EN: Term{Name: "TTL", Definition: "How long a DNS answer may be kept in a cache before it has to be asked for again."},
	},
	{
		PT:        Term{Name: "Zona", Definition: "A parte do DNS que é gerida em conjunto, normalmente um domínio e os seus nomes."},
		EN:        Term{Name: "Zone", Definition: "A part of the DNS that is managed as one unit, usually a domain and its names."},
		AliasesPT: []string{"zonas"},
		AliasesEN: []string{"zones"},
	},
	{
		PT:        Term{Name: "Resolvedor", Definition: "O serviço que faz as consultas DNS em nome de um computador. Se for validador, verifica também as assinaturas das respostas."},
		EN:        Term{Name: "Resolver", Definition: "The service that makes DNS queries on behalf of a computer. A validating one also checks the signatures on the answers."},
		AliasesPT: []string{"resolvedores"},
		AliasesEN: []string{"resolvers"},
	},
	{
		PT:        Term{Name: "Registador", Definition: "A empresa onde o nome de domínio é registado e renovado."},
		EN:        Term{Name: "Registrar", Definition: "The company through which a domain name is registered and renewed."},
		AliasesPT: []string{"registadores"},
		AliasesEN: []string{"registrars"},
	},
	{
		PT: Term{Name: "DNSSEC", Definition: "Assinaturas digitais no DNS que permitem verificar que uma resposta é autêntica e não foi alterada. Não escondem o conteúdo."},
		EN: Term{Name: "DNSSEC", Definition: "Digital signatures in the DNS that let a reader check that an answer is genuine and unaltered. They do not hide the content."},
	},
	{
		PT: Term{Name: "DS", Definition: "Um registo publicado no nível acima do domínio, com um resumo de uma chave DNSSEC da zona. Liga a zona à cadeia de confiança."},
		EN: Term{Name: "DS", Definition: "A record published one level above the domain, holding a digest of a DNSSEC key of the zone. It links the zone into the chain of trust."},
	},
	{
		PT: Term{Name: "Cadeia de confiança", Definition: "A sequência de assinaturas, desde o topo do DNS até ao domínio, em que cada nível confirma a chave do nível seguinte."},
		EN: Term{Name: "Chain of trust", Definition: "The sequence of signatures from the top of the DNS down to the domain, where each level vouches for the key of the next."},
	},
	{
		PT: Term{Name: "SMTP", Definition: "O protocolo usado para enviar correio eletrónico entre servidores."},
		EN: Term{Name: "SMTP", Definition: "The protocol used to send email between servers."},
	},
	{
		PT: Term{Name: "MX", Definition: "O registo DNS que indica os servidores que recebem o correio de um domínio. Também se chama assim a esses servidores."},
		EN: Term{Name: "MX", Definition: "The DNS record that names the servers receiving email for a domain. The name is also used for those servers."},
	},
	{
		PT: Term{Name: "MX nulo", Definition: "Um registo MX especial que declara que o domínio não recebe correio."},
		EN: Term{Name: "Null MX", Definition: "A special MX record declaring that the domain does not receive email."},
	},
	{
		PT: Term{Name: "SPF", Definition: "Uma lista, publicada no DNS, dos servidores autorizados a enviar correio em nome de um domínio."},
		EN: Term{Name: "SPF", Definition: "A list, published in the DNS, of the servers allowed to send email on behalf of a domain."},
	},
	{
		PT: Term{Name: "DKIM", Definition: "Uma assinatura digital nas mensagens que permite ao recetor confirmar que um domínio as assinou e que as partes assinadas não mudaram."},
		EN: Term{Name: "DKIM", Definition: "A digital signature on messages that lets the receiver confirm that a domain signed them and that the signed parts were not changed."},
	},
	{
		PT:        Term{Name: "Seletor", Definition: "Um nome que indica qual das chaves publicadas por um domínio serve para verificar uma assinatura de correio."},
		EN:        Term{Name: "Selector", Definition: "A name that says which of the keys published by a domain is the one to verify a mail signature with."},
		AliasesPT: []string{"seletores"},
		AliasesEN: []string{"selectors"},
	},
	{
		PT: Term{Name: "DMARC", Definition: "Uma regra publicada no DNS que diz aos recetores o que fazer com correio que não prova vir do domínio mostrado no remetente."},
		EN: Term{Name: "DMARC", Definition: "A rule published in the DNS that tells receivers what to do with email that cannot prove it comes from the domain shown as sender."},
	},
	{
		PT: Term{Name: "quarantine", Definition: "Política de correio em que o domínio pede que as mensagens que falham a verificação sejam tratadas como suspeitas, por exemplo enviadas para o spam."},
		EN: Term{Name: "quarantine", Definition: "A mail policy in which the domain asks that messages failing the check be treated as suspicious, for example sent to the spam folder."},
	},
	{
		PT:        Term{Name: "Relatórios agregados", Definition: "Resumos periódicos que os recetores enviam ao domínio sobre o correio que viram em seu nome e os resultados das verificações."},
		EN:        Term{Name: "Aggregate reports", Definition: "Periodic summaries that receivers send to a domain about the mail they saw in its name and the results of the checks."},
		AliasesPT: []string{"relatório agregado"},
		AliasesEN: []string{"aggregate report"},
	},
	{
		PT: Term{Name: "rua", Definition: "A parte da regra de correio do domínio que indica para onde enviar os relatórios."},
		EN: Term{Name: "rua", Definition: "The part of a domain's mail rule that says where reports should be sent."},
	},
	{
		PT:        Term{Name: "Falsificação do domínio", Definition: "Enviar mensagens que parecem vir de um domínio sem autorização de quem o gere."},
		EN:        Term{Name: "Spoofing", Definition: "Sending messages that appear to come from a domain without permission from whoever runs it."},
		AliasesPT: []string{"falsificar o domínio", "falsificação de domínio", "falsificar email", "mensagens falsificadas"},
		AliasesEN: []string{"spoof", "spoofed"},
	},
	{
		PT: Term{Name: "EHLO", Definition: "A saudação com que um servidor de correio inicia a conversa com outro, que responde com a lista do que suporta."},
		EN: Term{Name: "EHLO", Definition: "The greeting with which one mail server opens a conversation with another, which replies with the list of what it supports."},
	},
	{
		PT: Term{Name: "STARTTLS", Definition: "O comando que passa uma ligação de correio sem cifra para uma ligação cifrada."},
		EN: Term{Name: "STARTTLS", Definition: "The command that upgrades an unencrypted mail connection to an encrypted one."},
	},
	{
		PT: Term{Name: "MTA-STS", Definition: "Uma política com que um domínio pede aos servidores que lhe enviam correio que usem cifra e verifiquem o certificado."},
		EN: Term{Name: "MTA-STS", Definition: "A policy through which a domain asks servers sending it email to use encryption and to check the certificate."},
	},
	{
		PT:        Term{Name: "Modo enforce", Definition: "O modo da política de correio cifrado em que quem a respeita não entrega a mensagem se a ligação segura falhar."},
		EN:        Term{Name: "Enforce mode", Definition: "The mode of the encrypted mail policy in which senders that honour it do not deliver a message if the secure connection fails."},
		AliasesPT: []string{"mode: enforce", "passar a enforce", "Só enforce"},
		AliasesEN: []string{"mode: enforce", "Only enforce", "moving to enforce"},
	},
	{
		PT: Term{Name: "TLS-RPT", Definition: "Relatórios que os servidores de outras organizações enviam ao domínio sobre falhas ao estabelecer ligações de correio cifradas."},
		EN: Term{Name: "TLS-RPT", Definition: "Reports that other organisations' servers send to a domain about failures in setting up encrypted mail connections."},
	},
	{
		PT: Term{Name: "DANE", Definition: "Um método que usa o DNS assinado para indicar que certificado ou chave um servidor deve apresentar."},
		EN: Term{Name: "DANE", Definition: "A method that uses the signed DNS to state which certificate or key a server is expected to present."},
	},
	{
		PT: Term{Name: "TLSA", Definition: "O registo DNS que diz que certificado ou chave um servidor deve apresentar."},
		EN: Term{Name: "TLSA", Definition: "The DNS record that states which certificate or key a server is expected to present."},
	},
	{
		PT: Term{Name: "DANE-EE", Definition: "Tipo de registo TLSA que identifica o certificado ou a chave do próprio servidor."},
		EN: Term{Name: "DANE-EE", Definition: "A kind of TLSA record that identifies the server's own certificate or key."},
	},
	{
		PT: Term{Name: "DANE-TA", Definition: "Tipo de registo TLSA que identifica uma autoridade em que o certificado do servidor se deve apoiar."},
		EN: Term{Name: "DANE-TA", Definition: "A kind of TLSA record that identifies an authority that the server's certificate must chain up to."},
	},
	{
		PT: Term{Name: "TLS", Definition: "O protocolo que cifra e protege ligações na rede, por exemplo em sites e no correio."},
		EN: Term{Name: "TLS", Definition: "The protocol that encrypts and protects network connections, for example for websites and email."},
	},
	{
		PT: Term{Name: "SSLv3", Definition: "Uma versão muito antiga do protocolo de ligações cifradas, hoje proibida pelas normas técnicas."},
		EN: Term{Name: "SSLv3", Definition: "A very old version of the protocol for encrypted connections, now forbidden by the technical standards."},
	},
	{
		PT: Term{Name: "Handshake", Definition: "A troca inicial de mensagens em que os dois lados acordam como cifrar a ligação e se identificam."},
		EN: Term{Name: "Handshake", Definition: "The opening exchange in which both sides agree how to encrypt the connection and identify themselves."},
	},
	{
		PT: Term{Name: "Downgrade", Definition: "Um ataque em que alguém no meio da rede força os dois lados a usar uma proteção mais fraca, ou nenhuma."},
		EN: Term{Name: "Downgrade", Definition: "An attack in which someone on the network forces both sides to use weaker protection, or none."},
	},
	{
		PT: Term{Name: "Em claro", Definition: "Sem cifra: quem observar a rede pode ler o conteúdo."},
		EN: Term{Name: "Clear text", Definition: "Not encrypted: anyone watching the network can read the content."},
	},
	{
		PT:        Term{Name: "Suite de cifras", Definition: "O conjunto de algoritmos que protege uma ligação cifrada. O servidor e o cliente escolhem um que ambos aceitem."},
		EN:        Term{Name: "Cipher suite", Definition: "The set of algorithms that protects an encrypted connection. Server and client pick one that both accept."},
		AliasesPT: []string{"suites de cifras", "suite", "suites"},
		AliasesEN: []string{"cipher suites", "suite", "suites"},
	},
	{
		PT:        Term{Name: "Sigilo futuro", Definition: "Propriedade que impede que o roubo posterior da chave do servidor permita decifrar conversas antigas que tenham sido gravadas."},
		EN:        Term{Name: "Forward secrecy", Definition: "A property that stops a later theft of the server key from being used to decrypt old recorded conversations."},
		AliasesPT: []string{"forward secrecy"},
	},
	{
		PT: Term{Name: "Troca de chaves", Definition: "A forma como os dois lados de uma ligação chegam às chaves secretas que vão usar."},
		EN: Term{Name: "Key exchange", Definition: "The way the two sides of a connection arrive at the secret keys they will use."},
	},
	{
		PT:        Term{Name: "ECDHE", Definition: "Uma troca de chaves que cria chaves temporárias para cada ligação. A variante sem curvas elípticas chama-se DHE."},
		EN:        Term{Name: "ECDHE", Definition: "A key exchange that creates temporary keys for each connection. The variant without elliptic curves is called DHE."},
		AliasesPT: []string{"DHE"},
		AliasesEN: []string{"DHE"},
	},
	{
		PT: Term{Name: "AEAD", Definition: "Um tipo de cifra moderno que, na mesma operação, esconde os dados e deteta se foram alterados."},
		EN: Term{Name: "AEAD", Definition: "A modern kind of encryption that hides the data and detects tampering in a single operation."},
	},
	{
		PT:        Term{Name: "RC4", Definition: "Um algoritmo de cifra antigo e considerado inseguro, tal como o DES e o 3DES."},
		EN:        Term{Name: "RC4", Definition: "An old encryption algorithm considered insecure, as are DES and 3DES."},
		AliasesPT: []string{"3DES"},
		AliasesEN: []string{"3DES"},
	},
	{
		PT: Term{Name: "RSA", Definition: "Um algoritmo muito usado de chave pública e privada. A força depende do tamanho da chave, medido em bits."},
		EN: Term{Name: "RSA", Definition: "A widely used public and private key algorithm. Its strength depends on the key size, measured in bits."},
	},
	{
		PT: Term{Name: "ECDSA", Definition: "Um algoritmo de assinatura digital baseado em curvas elípticas, que usa chaves mais curtas do que o RSA."},
		EN: Term{Name: "ECDSA", Definition: "A digital signature algorithm based on elliptic curves, using shorter keys than RSA."},
	},
	{
		PT: Term{Name: "Ed25519", Definition: "Um algoritmo moderno de assinatura digital baseado em curvas elípticas."},
		EN: Term{Name: "Ed25519", Definition: "A modern digital signature algorithm based on elliptic curves."},
	},
	{
		PT:        Term{Name: "Curvas elípticas", Definition: "Uma base matemática para criptografia de chave pública que permite chaves mais curtas."},
		EN:        Term{Name: "Elliptic curves", Definition: "A mathematical basis for public key cryptography that allows shorter keys."},
		AliasesPT: []string{"curva elíptica"},
		AliasesEN: []string{"elliptic curve"},
	},
	{
		PT:        Term{Name: "Chave pública", Definition: "A metade de um par de chaves que pode ser divulgada e serve, por exemplo, para verificar assinaturas feitas com a metade secreta."},
		EN:        Term{Name: "Public key", Definition: "The half of a key pair that can be shared and is used, for example, to verify signatures made with the secret half."},
		AliasesPT: []string{"chaves públicas"},
		AliasesEN: []string{"public keys"},
	},
	{
		PT: Term{Name: "SHA", Definition: "Uma família de funções que calculam um resumo de comprimento fixo de quaisquer dados. A versão SHA-1 é fraca; a SHA-256 é uma das atuais."},
		EN: Term{Name: "SHA", Definition: "A family of functions that compute a fixed-length summary of any data. The SHA-1 version is weak; SHA-256 is one of the current ones."},
	},
	{
		PT: Term{Name: "MD5", Definition: "Uma função de resumo antiga, considerada insegura para assinaturas."},
		EN: Term{Name: "MD5", Definition: "An old summary (hash) function considered insecure for signatures."},
	},
	{
		PT:        Term{Name: "Digest", Definition: "Um resumo de comprimento fixo calculado a partir de dados, usado para confirmar que são os mesmos."},
		EN:        Term{Name: "Digest", Definition: "A fixed-length summary computed from data, used to confirm that it is the same data."},
		AliasesPT: []string{"digests"},
		AliasesEN: []string{"digests"},
	},
	{
		PT:        Term{Name: "CA", Definition: "Autoridade de certificação: a organização que emite certificados e confirma a quem pertencem."},
		EN:        Term{Name: "CA", Definition: "Certificate authority: an organisation that issues certificates and vouches for who they belong to."},
		AliasesPT: []string{"CAs", "autoridade de certificação", "autoridades de certificação"},
		AliasesEN: []string{"CAs", "certificate authority", "certificate authorities"},
	},
	{
		PT: Term{Name: "CAA", Definition: "Um registo DNS que diz que autoridades podem emitir certificados para um domínio."},
		EN: Term{Name: "CAA", Definition: "A DNS record that says which authorities may issue certificates for a domain."},
	},
	{
		PT: Term{Name: "iodef", Definition: "A parte do registo sobre emissão de certificados que indica um contacto para comunicar pedidos que violem a regra."},
		EN: Term{Name: "iodef", Definition: "The part of the certificate issuance record that gives a contact for reporting requests that break the rule."},
	},
	{
		PT:        Term{Name: "Cadeia de certificados", Definition: "A sequência que liga o certificado de um servidor, através de certificados intermédios, a uma autoridade em que o cliente confia."},
		EN:        Term{Name: "Certificate chain", Definition: "The sequence linking a server certificate, through intermediate certificates, to an authority the client trusts."},
		AliasesPT: []string{"cadeia completa", "cadeia enviada"},
		AliasesEN: []string{"full chain", "chain sent"},
	},
	{
		PT: Term{Name: "Intermédias", Definition: "Certificados que ficam entre o do servidor e o da autoridade de topo, e que o servidor deve enviar."},
		EN: Term{Name: "Intermediates", Definition: "Certificates that sit between the server's one and the top authority's one, and that the server should send."},
	},
	{
		PT: Term{Name: "Raiz", Definition: "Num certificado, o certificado de topo da cadeia, em que os clientes confiam diretamente."},
		EN: Term{Name: "Root", Definition: "For certificates, the one at the top of the chain, which clients trust directly."},
	},
	{
		PT:        Term{Name: "Autoassinado", Definition: "Um certificado assinado com a sua própria chave, sem uma autoridade independente que o confirme."},
		EN:        Term{Name: "Self-signed", Definition: "A certificate signed with its own key, with no independent authority vouching for it."},
		AliasesPT: []string{"autoassinados"},
	},
	{
		PT:        Term{Name: "Subject Alternative Name", Definition: "O campo de um certificado que lista os nomes para os quais ele é válido."},
		EN:        Term{Name: "Subject Alternative Name", Definition: "The field of a certificate that lists the names it is valid for."},
		AliasesPT: []string{"SAN"},
		AliasesEN: []string{"SAN"},
	},
	{
		PT: Term{Name: "Wildcard", Definition: "Um certificado ou padrão com um asterisco, que abrange vários subdomínios do mesmo nível."},
		EN: Term{Name: "Wildcard", Definition: "A certificate or pattern with an asterisk that covers many subdomains at the same level."},
	},
	{
		PT: Term{Name: "X.509", Definition: "O formato normalizado dos certificados digitais usados em ligações cifradas."},
		EN: Term{Name: "X.509", Definition: "The standard format of the digital certificates used for encrypted connections."},
	},
	{
		PT: Term{Name: "ACME", Definition: "Um protocolo para pedir e renovar certificados automaticamente."},
		EN: Term{Name: "ACME", Definition: "A protocol for requesting and renewing certificates automatically."},
	},
	{
		PT: Term{Name: "PKI", Definition: "O conjunto de autoridades, certificados e regras que permite confiar em chaves públicas."},
		EN: Term{Name: "PKI", Definition: "The set of authorities, certificates and rules that makes it possible to trust public keys."},
	},
	{
		PT: Term{Name: "CA/Browser Forum", Definition: "O grupo de autoridades de certificação e de fabricantes de browsers e de outro software que confia em certificados, que define regras para os certificados públicos."},
		EN: Term{Name: "CA/Browser Forum", Definition: "The group of certificate authorities and makers of browsers and other software that rely on certificates, which sets rules for public certificates."},
	},
	{
		PT: Term{Name: "Rotação de chaves", Definition: "Substituir periodicamente as chaves criptográficas por chaves novas."},
		EN: Term{Name: "Key rotation", Definition: "Regularly replacing cryptographic keys with new ones."},
	},
	{
		PT:        Term{Name: "Impressão SHA-256", Definition: "Um código curto calculado a partir de um certificado, que serve para o identificar."},
		EN:        Term{Name: "Fingerprint", Definition: "A short code computed from a certificate, used to identify it."},
		AliasesPT: []string{"impressão digital"},
	},
	{
		PT: Term{Name: "HTTPS", Definition: "A versão cifrada do protocolo usado pelos sites."},
		EN: Term{Name: "HTTPS", Definition: "The encrypted version of the protocol used by websites."},
	},
	{
		PT: Term{Name: "HTTP", Definition: "O protocolo com que browsers e sites trocam pedidos e respostas."},
		EN: Term{Name: "HTTP", Definition: "The protocol that browsers and websites use to exchange requests and responses."},
	},
	{
		PT:        Term{Name: "Cabeçalho", Definition: "Informação que acompanha uma mensagem de correio ou uma resposta de um site, além do conteúdo. Alguns cabeçalhos dão instruções ao browser."},
		EN:        Term{Name: "Header", Definition: "Information sent along with an email or a website response, besides the content. Some headers give instructions to the browser."},
		AliasesPT: []string{"cabeçalhos"},
		AliasesEN: []string{"headers"},
	},
	{
		PT:        Term{Name: "Redirecionamento", Definition: "Uma resposta que manda quem fez o pedido para outro endereço."},
		EN:        Term{Name: "Redirects", Definition: "A response that sends the requester to another address."},
		AliasesPT: []string{"redirecionamentos", "redirecionar", "sem redirecionar"},
		AliasesEN: []string{"no redirect"},
	},
	{
		PT: Term{Name: "5xx", Definition: "Códigos de resposta de um site, entre 500 e 599, que indicam um erro do lado do servidor."},
		EN: Term{Name: "5xx", Definition: "Website response codes from 500 to 599, which indicate an error on the server side."},
	},
	{
		PT: Term{Name: "HSTS", Definition: "Uma instrução de um site para que o browser só lhe aceda por ligação cifrada durante um certo período."},
		EN: Term{Name: "HSTS", Definition: "An instruction from a website telling the browser to use only encrypted connections to it for a set period."},
	},
	{
		PT:        Term{Name: "CSP", Definition: "Uma regra enviada por um site que limita de onde o browser pode carregar código e outros recursos."},
		EN:        Term{Name: "CSP", Definition: "A rule sent by a website that limits where the browser may load code and other resources from."},
		AliasesPT: []string{"Content-Security-Policy"},
		AliasesEN: []string{"Content-Security-Policy"},
	},
	{
		PT:        Term{Name: "Modo só de relatório", Definition: "Um modo em que o browser comunica ou regista o que a regra bloquearia, sem bloquear nada."},
		EN:        Term{Name: "Report-only mode", Definition: "A mode in which the browser reports or logs what the rule would block, without blocking anything."},
		AliasesPT: []string{"Report-Only"},
		AliasesEN: []string{"Report-Only"},
	},
	{
		PT: Term{Name: "XSS", Definition: "Uma falha de um site que permite a um atacante fazer correr o seu código no browser de quem o visita."},
		EN: Term{Name: "XSS", Definition: "A website flaw that lets an attacker run their own code in a visitor's browser."},
	},
	{
		PT:        Term{Name: "Firewall", Definition: "Um filtro que permite ou bloqueia ligações de rede segundo regras."},
		EN:        Term{Name: "Firewall", Definition: "A filter that allows or blocks network connections according to rules."},
		AliasesPT: []string{"firewalls"},
		AliasesEN: []string{"firewalls"},
	},
	{
		PT:        Term{Name: "Porta", Definition: "Um número que identifica um serviço num servidor, por exemplo 25 para correio e 443 para sites cifrados."},
		EN:        Term{Name: "Port", Definition: "A number that identifies a service on a server, for example 25 for mail and 443 for encrypted websites."},
		AliasesPT: []string{"portas"},
		AliasesEN: []string{"ports"},
	},
	{
		PT:        Term{Name: "Balanceador", Definition: "Um equipamento ou programa que distribui ligações por vários servidores."},
		EN:        Term{Name: "Load balancer", Definition: "A device or program that spreads connections across several servers."},
		AliasesPT: []string{"balanceadores"},
		AliasesEN: []string{"load balancers"},
	},
	{
		PT: Term{Name: "Servidor de origem", Definition: "O servidor onde o site realmente está, por trás de serviços intermédios."},
		EN: Term{Name: "Origin server", Definition: "The server where a website actually lives, behind any intermediary services."},
	},
	{
		PT: Term{Name: "CDN", Definition: "Uma rede de servidores em vários locais que entrega o conteúdo de um site por conta deste."},
		EN: Term{Name: "CDN", Definition: "A network of servers in many places that delivers a website's content on its behalf."},
	},
	{
		PT:        Term{Name: "Endereço IP", Definition: "O número que identifica um destino numa rede. Há duas versões, IPv4 e IPv6."},
		EN:        Term{Name: "IP address", Definition: "The number that identifies a destination on a network. There are two versions, IPv4 and IPv6."},
		AliasesPT: []string{"IP", "IPv4", "IPv6", "ip4", "ip6", "endereços IP"},
		AliasesEN: []string{"IP", "IPv4", "IPv6", "ip4", "ip6", "IP addresses"},
	},
	{
		PT: Term{Name: "Anycast", Definition: "Técnica em que o mesmo endereço é anunciado a partir de vários locais, e o tráfego segue normalmente para um dos mais próximos na rede."},
		EN: Term{Name: "Anycast", Definition: "A technique in which the same address is announced from several places, and traffic usually goes to one that is close in network terms."},
	},
	{
		PT: Term{Name: "BGP", Definition: "O protocolo com que as grandes redes da Internet anunciam umas às outras que endereços sabem alcançar."},
		EN: Term{Name: "BGP", Definition: "The protocol with which the large networks of the Internet tell each other which addresses they can reach."},
	},
	{
		PT:        Term{Name: "Sistema autónomo", Definition: "Uma rede, ou conjunto de redes, com gestão de encaminhamento própria, identificada por um número."},
		EN:        Term{Name: "Autonomous system", Definition: "A network, or group of networks, with its own routing management, identified by a number."},
		AliasesPT: []string{"sistemas autónomos"},
		AliasesEN: []string{"autonomous systems"},
	},
	{
		PT:        Term{Name: "Prefixo", Definition: "Um bloco de endereços IP seguidos, anunciado como um todo."},
		EN:        Term{Name: "Prefix", Definition: "A block of consecutive IP addresses announced as a whole."},
		AliasesPT: []string{"prefixos"},
		AliasesEN: []string{"prefixes"},
	},
	{
		PT:        Term{Name: "Desvio de rota", Definition: "O anúncio indevido de endereços de outrem, que leva tráfego para a rede errada."},
		EN:        Term{Name: "Route hijack", Definition: "An illegitimate announcement of someone else's addresses, which draws traffic to the wrong network."},
		AliasesPT: []string{"desvios de rota", "route hijack"},
		AliasesEN: []string{"route hijacks"},
	},
	{
		PT: Term{Name: "RPKI", Definition: "Um sistema de certificados que permite verificar que rede está autorizada a anunciar um bloco de endereços."},
		EN: Term{Name: "RPKI", Definition: "A certificate system that makes it possible to check which network is authorised to announce a block of addresses."},
	},
	{
		PT:        Term{Name: "ROA", Definition: "Uma declaração assinada que indica que rede pode anunciar um dado bloco de endereços."},
		EN:        Term{Name: "ROA", Definition: "A signed statement saying which network may announce a given block of addresses."},
		AliasesPT: []string{"ROAs"},
		AliasesEN: []string{"ROAs"},
	},
	{
		PT: Term{Name: "maxLength", Definition: "O campo de uma autorização de encaminhamento que limita até que ponto o bloco de endereços pode ser anunciado em blocos mais pequenos."},
		EN: Term{Name: "maxLength", Definition: "The field of a routing authorisation that limits how far the address block may be announced as smaller blocks."},
	},
	{
		PT: Term{Name: "RIPEstat", Definition: "Um serviço público do RIPE NCC, o registo regional de endereços da Europa, com dados sobre endereços e encaminhamento na Internet."},
		EN: Term{Name: "RIPEstat", Definition: "A public service of the RIPE NCC, the regional address registry for Europe, with data about Internet addresses and routing."},
	},
	{
		PT: Term{Name: "IANA", Definition: "A entidade que mantém as listas oficiais de números e parâmetros usados nos protocolos da Internet."},
		EN: Term{Name: "IANA", Definition: "The body that keeps the official lists of numbers and parameters used by Internet protocols."},
	},
	{
		PT:        Term{Name: "RFC", Definition: "Um documento da série onde são publicadas as normas técnicas da Internet. Nem todos são normas, e um RFC não é uma lei."},
		EN:        Term{Name: "RFC", Definition: "A document in the series where Internet technical standards are published. Not all of them are standards, and an RFC is not a law."},
		AliasesPT: []string{"RFCs"},
		AliasesEN: []string{"RFCs"},
	},
	{
		PT:        Term{Name: "NIS2", Definition: "A diretiva da União Europeia, 2022/2555, sobre cibersegurança, que cada Estado-Membro transpõe para a sua lei."},
		EN:        Term{Name: "NIS2", Definition: "The European Union directive on cybersecurity, 2022/2555, which each member state writes into its own law."},
		AliasesPT: []string{"NIS 2", "SRI 2"},
		AliasesEN: []string{"NIS 2"},
	},
	{
		PT: Term{Name: "CNCS", Definition: "O Centro Nacional de Cibersegurança, a autoridade nacional de cibersegurança em Portugal."},
		EN: Term{Name: "CNCS", Definition: "The Portuguese National Cybersecurity Centre, the national cybersecurity authority."},
	},
	{
		PT: Term{Name: "ENISA", Definition: "A Agência da União Europeia para a Cibersegurança."},
		EN: Term{Name: "ENISA", Definition: "The European Union Agency for Cybersecurity."},
	},
	{
		PT:        Term{Name: "Entidades essenciais", Definition: "Uma das categorias legais de organizações abrangidas pelas regras de cibersegurança, com a supervisão mais exigente. A lei define quem nela entra."},
		EN:        Term{Name: "Essential entities", Definition: "One of the legal categories of organisations covered by the cybersecurity rules, with the closest supervision. The law defines who falls in it."},
		AliasesPT: []string{"entidade essencial", "essenciais e importantes"},
		AliasesEN: []string{"essential entity", "essential and important"},
	},
	{
		PT:        Term{Name: "Entidades importantes", Definition: "Uma das categorias legais de organizações abrangidas pelas regras de cibersegurança, em regra com supervisão posterior, perante indícios de falhas. A lei define quem nela entra."},
		EN:        Term{Name: "Important entities", Definition: "One of the legal categories of organisations covered by the cybersecurity rules, generally supervised after the fact, on signs of problems. The law defines who falls in it."},
		AliasesPT: []string{"entidade importante", "essenciais e importantes"},
		AliasesEN: []string{"important entity", "essential and important"},
	},
	{
		PT:        Term{Name: "Entidades públicas relevantes", Definition: "Categoria do regime português para entidades públicas que não sejam essenciais nem importantes, com grupos A e B. Ser uma entidade pública não chega, e nem todas cabem num grupo. A lei define quem nela entra."},
		EN:        Term{Name: "Public relevant entities", Definition: "A category of the Portuguese regime for public bodies that are neither essential nor important, with groups A and B. Being a public body is not enough, and not every one fits a group. The law defines who falls in it."},
		AliasesPT: []string{"entidade pública relevante", "entidades públicas relevantes"},
		AliasesEN: []string{"public relevant entity", "public relevant entities"},
	},
}
