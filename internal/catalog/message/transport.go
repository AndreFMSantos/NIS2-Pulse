package message

// Connections, shared by the HTTPS checks.
var (
	NoDialer = def("transport.no_dialer",
		"no dialer available",
		"não há forma de abrir ligações")
	ConnNonPublic = def("transport.conn.non_public",
		"%s resolves to a non-public address, so nis2-pulse refused to connect (safety rule)",
		"%s aponta para um endereço não público, por isso o nis2-pulse recusou ligar-se (regra de segurança)")
	ConnNoAddress = def("transport.conn.no_address",
		"the name has no address, so there is no HTTPS service to test",
		"o nome não tem nenhum endereço, por isso não há serviço HTTPS para testar")
	ConnRefused443 = def("transport.conn.refused_443",
		"nothing listens on port 443: the domain has no HTTPS service",
		"nada responde na porta 443: o domínio não tem serviço HTTPS")
	ConnUnreachable443 = def("transport.conn.unreachable_443",
		"the network is unreachable from here, so port 443 could not be tested",
		"não há caminho de rede a partir daqui, por isso a porta 443 não pôde ser testada")
	ConnTimedOut = def("transport.conn.timed_out",
		"the connection to %s timed out",
		"a ligação a %s excedeu o tempo limite")
	ConnFailed = def("transport.conn.failed",
		"could not test %s: %v",
		"não foi possível testar %s: %v")
)

// TLS versions and cipher suites.
var (
	TLSNotTLS = def("transport.tls.not_tls",
		"port 443 answered with something that is not TLS: %s",
		"a porta 443 respondeu com algo que não é TLS: %s")
	TLSNothingAccepted = def("transport.tls.nothing_accepted",
		"the server accepted none of the protocol versions and suites offered; it may require a specific host name (SNI) or a client certificate, so no verdict is given",
		"o servidor não aceitou nenhuma das versões de protocolo e conjuntos de cifras propostos; pode exigir um nome de servidor específico (SNI) ou um certificado de cliente, por isso não é dado nenhum veredicto")
	TLSIncomplete = def("transport.tls.incomplete",
		"scan incomplete: the connection budget or a timeout stopped it before every suite was tried, so a clean result cannot be claimed",
		"análise incompleta: o limite de ligações ou o tempo esgotado pararam-na antes de todos os conjuntos de cifras serem testados, por isso não se pode afirmar que está tudo bem")
	TLSSSLv3 = def("transport.tls.sslv3",
		"SSLv3 is broken (POODLE) and was prohibited by RFC 7568",
		"o SSLv3 está quebrado (ataque POODLE) e foi proibido pela RFC 7568")
	TLSDeprecatedVersion = def("transport.tls.deprecated_version",
		"%s was deprecated by RFC 8996",
		"o %s foi declarado obsoleto pela RFC 8996")
	TLSNoModern = def("transport.tls.no_modern",
		"the server accepts neither TLS 1.2 nor TLS 1.3",
		"o servidor não aceita TLS 1.2 nem TLS 1.3")
	TLSNo13 = def("transport.tls.no_13",
		"TLS 1.3 (RFC 9846) is not supported: it removes the legacy algorithms TLS 1.2 still allows, and all its key exchanges have forward secrecy",
		"o TLS 1.3 (RFC 9846) não é suportado: elimina os algoritmos antigos que o TLS 1.2 ainda permite, e todas as suas trocas de chaves têm forward secrecy")
	TLSDiscouraged = def("transport.tls.discouraged",
		"the IANA TLS registry marks these suites as discouraged; most use a static RSA key exchange, which gives no forward secrecy",
		"o registo TLS da IANA desaconselha estes conjuntos de cifras; a maioria usa troca de chaves RSA estática, que não dá sigilo futuro (forward secrecy)")
	TLSNoForwardSecrecy = def("transport.tls.no_forward_secrecy",
		"no accepted suite gives forward secrecy: anyone who later obtains the server key can decrypt recorded traffic",
		"nenhum conjunto de cifras aceite dá sigilo futuro (forward secrecy): quem mais tarde obtiver a chave do servidor consegue decifrar o tráfego que tiver gravado")
	TLSPartialForwardSecrecy = def("transport.tls.partial_forward_secrecy",
		"the server also accepts suites without forward secrecy, and a client can be steered towards them",
		"o servidor também aceita conjuntos de cifras sem sigilo futuro (forward secrecy), e um cliente pode ser levado a usá-los")
	TLSConnectionsUsed = def("transport.tls.connections_used",
		"%d connections used",
		"ligações usadas: %d")

	SuiteIANADiscouraged = def("transport.suite.iana_discouraged",
		"discouraged by the IANA TLS registry",
		"desaconselhado pelo registo TLS da IANA")
	SuiteNull = def("transport.suite.null",
		"NULL encryption: the traffic is not encrypted",
		"cifra NULL: o tráfego não é cifrado")
	SuiteExport = def("transport.suite.export",
		"export-grade cipher: deliberately weakened key, breakable in minutes",
		"cifra de exportação: chave enfraquecida de propósito, que se quebra em minutos")
	SuiteAnonymous = def("transport.suite.anonymous",
		"anonymous key exchange: the server is not authenticated",
		"troca de chaves anónima: o servidor não é autenticado")
	SuiteRC4 = def("transport.suite.rc4",
		"RC4 is broken (RFC 7465 prohibits it)",
		"o RC4 está quebrado (a RFC 7465 proíbe-o)")
	SuiteDES = def("transport.suite.des",
		"single DES has a 56-bit key and can be brute-forced",
		"o DES simples tem uma chave de 56 bits, que se descobre por tentativa de todas as chaves")
	SuiteRC2 = def("transport.suite.rc2",
		"RC2 is obsolete and weak",
		"o RC2 é obsoleto e fraco")
	SuiteMD5 = def("transport.suite.md5",
		"MD5 is broken as a message authentication hash",
		"o MD5 está quebrado como função para autenticar mensagens")
	Suite3DES = def("transport.suite.3des",
		"3DES has 64-bit blocks and is vulnerable to Sweet32 (CVE-2016-2183)",
		"o 3DES usa blocos de 64 bits e é vulnerável ao ataque Sweet32 (CVE-2016-2183)")
	SuiteIDEA = def("transport.suite.idea",
		"IDEA is obsolete",
		"o IDEA é obsoleto")
	SuiteRFC10015RSA = def("transport.suite.rfc10015_rsa",
		"static RSA key exchange is prohibited in TLS 1.2 (RFC 10015 §4: servers MUST NOT select it)",
		"a troca de chaves RSA estática é proibida em TLS 1.2 (RFC 10015 §4: os servidores não a podem escolher)")
	SuiteRFC10015DH = def("transport.suite.rfc10015_dh",
		"non-ephemeral DH key exchange is prohibited in TLS 1.2 (RFC 10015 §2: servers MUST NOT select it)",
		"a troca de chaves DH fixa (não efémera) é proibida em TLS 1.2 (RFC 10015 §2: os servidores não a podem escolher)")
	SuiteRFC10015DHE = def("transport.suite.rfc10015_dhe",
		"finite-field DHE key exchange is prohibited in TLS 1.2 (RFC 10015 §3: servers MUST NOT select it)",
		"a troca de chaves DHE de corpo finito é proibida em TLS 1.2 (RFC 10015 §3: os servidores não a podem escolher)")
)

// Certificates.
var (
	CertHandshakeFailed = def("transport.cert.handshake_failed",
		"the TLS handshake with %s could not be completed (%v), so its certificate could not be read",
		"não foi possível concluir a negociação TLS com %s (%v), por isso o certificado não pôde ser lido")
	CertHostname = def("transport.cert.hostname",
		"the certificate is not valid for %s; it covers only the names listed",
		"o certificado não é válido para %s; só abrange os nomes listados")
	CertExpired = def("transport.cert.expired",
		"the certificate of %q expired on %s (%d days ago): browsers and clients refuse it",
		"o certificado de %q expirou em %s (há %d dias): os browsers e outros programas recusam-no")
	CertNotYetValid = def("transport.cert.not_yet_valid",
		"the certificate of %q is not yet valid (it starts on %s)",
		"o certificado de %q ainda não é válido (começa a %s)")
	CertExpiresNow = def("transport.cert.expires_now",
		"the certificate expires in %d days: renew it now, and check that automatic renewal works",
		"o certificado expira dentro de %d dias: renove-o já e confirme que a renovação automática funciona")
	CertExpiresSoon = def("transport.cert.expires_soon",
		"the certificate expires in %d days: automatic renewal normally happens well before this",
		"o certificado expira dentro de %d dias: a renovação automática costuma acontecer bastante antes disto")
	CertValidFor = def("transport.cert.valid_for",
		"valid for another %d days",
		"válido por mais %d dias")
	CertLifetime = def("transport.cert.lifetime",
		"publicly trusted certificates issued on %s may not be valid for more than %d days (CA/Browser Forum Baseline Requirements 6.3.2): browsers may reject this one",
		"os certificados de confiança pública emitidos em %s não podem ter mais de %d dias de validade (Baseline Requirements do CA/Browser Forum, 6.3.2): os browsers podem rejeitar este")
	CertNextLimit = def("transport.cert.next_limit",
		"certificates issued from %s may not be valid for more than %d days, and this one lasts %d days: it will have to be replaced more often, so check that renewal is automatic",
		"os certificados emitidos a partir de %s não podem ter mais de %d dias de validade, e este dura %d dias: vai ter de ser substituído mais vezes, por isso confirme que a renovação é automática")
	CertRSATooSmall = def("transport.cert.rsa_too_small",
		"an RSA key of %d bits is too small: 2048 bits is the minimum accepted today",
		"uma chave RSA de %d bits é pequena demais: hoje o mínimo aceite são 2048 bits")
	CertCurveTooSmall = def("transport.cert.curve_too_small",
		"an elliptic curve of %d bits is too small: use P-256 or larger",
		"uma curva elíptica de %d bits é pequena demais: use P-256 ou maior")
	CertUnsupportedKey = def("transport.cert.unsupported_key",
		"unsupported public key type %s",
		"tipo de chave pública não suportado: %s")
	CertWeakSignature = def("transport.cert.weak_signature",
		"SHA-1 and MD5 signatures can be forged: no browser accepts them for a publicly trusted certificate",
		"as assinaturas com SHA-1 e MD5 podem ser falsificadas: nenhum browser as aceita num certificado de confiança pública")

	TrustSelfSigned = def("transport.trust.self_signed",
		"the server presents a self-signed certificate: nobody vouches for it",
		"o servidor apresenta um certificado assinado por si próprio: ninguém responde por ele")
	TrustUntrustedRoot = def("transport.trust.untrusted_root",
		"the chain ends in the root %q, which is not in the trust store",
		"a cadeia termina na raiz %q, que não está na lista de certificados de confiança")
	TrustLeafOnly = def("transport.trust.leaf_only",
		"the server sends only its own certificate and its issuer %q is not trusted: if the CA is a public one, the server is missing the intermediate certificate in its chain",
		"o servidor envia só o seu certificado, e o emissor %q não é de confiança: se for uma autoridade de certificação pública, falta o certificado intermédio na cadeia enviada pelo servidor")
	TrustUnknownIssuer = def("transport.trust.unknown_issuer",
		"the issuer %q of the last certificate sent (%q) is not in the trust store: the server may be missing an intermediate certificate, or the CA is not trusted",
		"o emissor %q do último certificado enviado (%q) não está na lista de certificados de confiança: pode faltar um certificado intermédio no servidor, ou a autoridade de certificação não é de confiança")
)

// Reasons why a server's answer is not TLS.
var (
	NotTLSFirstBytes = def("transport.not_tls.first_bytes",
		"the first bytes % x do not form a TLS record",
		"os primeiros bytes % x não formam um registo TLS")
	NotTLSHeader = def("transport.not_tls.header",
		"the first bytes % x do not form a TLS record header",
		"os primeiros bytes % x não formam o cabeçalho de um registo TLS")
	NotTLSShortAlert = def("transport.not_tls.short_alert",
		"alert record of %d byte(s), too short",
		"registo de alerta com %d byte(s), demasiado curto")
	NotTLSHandshakeTooLarge = def("transport.not_tls.handshake_too_large",
		"handshake message of %d bytes is too large for a ServerHello",
		"mensagem de negociação com %d bytes, demasiado grande para um ServerHello")
	NotTLSBadContinuation = def("transport.not_tls.bad_continuation",
		"a fragmented handshake continues with an invalid record % x",
		"uma negociação dividida em partes continua com um registo inválido % x")
	NotTLSMessageTooLarge = def("transport.not_tls.message_too_large",
		"the handshake message is too large for a ServerHello",
		"a mensagem de negociação é demasiado grande para um ServerHello")
	NotTLSWrongType = def("transport.not_tls.wrong_type",
		"the first handshake message has type %d, expected ServerHello (2)",
		"a primeira mensagem de negociação é do tipo %d; o esperado era ServerHello (2)")
	NotTLSShortHello = def("transport.not_tls.short_hello",
		"ServerHello of %d bytes is too short",
		"ServerHello com %d bytes, demasiado curto")
	NotTLSCutSession = def("transport.not_tls.cut_session",
		"ServerHello is cut short after the session id",
		"o ServerHello está cortado a seguir ao identificador de sessão")
	NotTLSExtensionsLength = def("transport.not_tls.extensions_length",
		"ServerHello extensions claim %d bytes but only %d follow",
		"as extensões do ServerHello anunciam %d bytes, mas só vêm %d")
	NotTLSCutExtension = def("transport.not_tls.cut_extension",
		"a ServerHello extension header is cut short",
		"o cabeçalho de uma extensão do ServerHello está cortado")
	NotTLSExtensionLength = def("transport.not_tls.extension_length",
		"a ServerHello extension claims %d bytes but only %d follow",
		"uma extensão do ServerHello anuncia %d bytes, mas só vêm %d")
)

// HTTP and its security headers.
var (
	NoHTTPClient = def("transport.http.no_client",
		"no HTTP client available",
		"não há cliente HTTP disponível")
	HTTPServerError = def("transport.http.server_error",
		"the server answered HTTP %d, an error: the site is not working properly, and the headers of an error page say nothing about the real site",
		"o servidor respondeu com o erro HTTP %d: o site não está a funcionar bem, e os cabeçalhos de uma página de erro não dizem nada sobre o site verdadeiro")
	HTTPNotJudged = def("transport.http.not_judged",
		"not judged: the server answered with an error",
		"não avaliado: o servidor respondeu com um erro")
	HTTPBadCertificate = def("transport.http.bad_certificate",
		"the certificate of %s is not valid, so the headers could not be read (see the transport.cert findings)",
		"o certificado de %s não é válido, por isso não foi possível ler os cabeçalhos (ver os resultados transport.cert)")
	HTTPPort80Closed = def("transport.http.port80_closed",
		"port 80 of %s is not serving plain HTTP",
		"a porta 80 de %s não responde em HTTP simples")
	HTTPHSTSOverHTTP = def("transport.http.hsts_over_http",
		"the server sent Strict-Transport-Security over plain HTTP: RFC 6797 §7.2 forbids including HSTS on non-secure responses (browsers ignore it, and it indicates misconfiguration)",
		"o servidor enviou Strict-Transport-Security numa resposta HTTP sem cifra: a RFC 6797 §7.2 proíbe enviar HSTS em transporte não seguro (os browsers ignoram-no)")
	HTTPNoHTTPSRedirect = def("transport.http.no_https_redirect",
		"plain HTTP answered HTTP %d without redirecting to https:// (RFC 6797 §7.2 recommends redirecting HTTP requests to HTTPS)",
		"o acesso em HTTP simples respondeu HTTP %d sem redirecionar para https:// (a RFC 6797 §7.2 recomenda redirecionar pedidos HTTP para HTTPS)")

	HSTSDuplicateDirective = def("transport.hsts.duplicate_directive",
		"the directive %q appears more than once",
		"a diretiva %q aparece mais do que uma vez")
	HSTSBadMaxAge = def("transport.hsts.bad_max_age",
		"max-age %q is not a non-negative number",
		"o valor de max-age %q não é um número igual ou superior a zero")
	HSTSNoMaxAge = def("transport.hsts.no_max_age",
		"the mandatory max-age directive is missing",
		"falta a diretiva obrigatória max-age")
	HSTSAbsent = def("transport.hsts.absent",
		"no Strict-Transport-Security header: browsers are not told to always use HTTPS for this site, so the first visit (or a stripped link) can still be downgraded to plain HTTP",
		"não há cabeçalho Strict-Transport-Security: não se diz aos browsers para usarem sempre HTTPS neste site, por isso a primeira visita (ou uma ligação alterada) ainda pode ser desviada para HTTP sem cifra")
	HSTSInvalid = def("transport.hsts.invalid",
		"the header is invalid, so browsers ignore it: %s",
		"o cabeçalho é inválido, por isso os browsers ignoram-no: %s")
	HSTSZero = def("transport.hsts.zero",
		"max-age=0 tells browsers to forget HSTS for this site",
		"max-age=0 diz aos browsers para esquecerem o HSTS deste site")
	HSTSSeveral = def("transport.hsts.several",
		"the server sends more than one Strict-Transport-Security header; browsers use only the first (often a proxy and the application both add it)",
		"o servidor envia mais do que um cabeçalho Strict-Transport-Security; os browsers usam só o primeiro (é comum um proxy e a aplicação acrescentarem-no os dois)")
	HSTSShort = def("transport.hsts.short",
		"max-age is %d seconds; use at least %d (one year), ideally 63072000 (two years)",
		"o max-age é de %d segundos; use pelo menos %d (um ano), de preferência 63072000 (dois anos)")
	HSTSNoSubdomains = def("transport.hsts.no_subdomains",
		"includeSubDomains is not set: subdomains are not covered (set it only once every subdomain serves HTTPS)",
		"falta includeSubDomains: os subdomínios não ficam abrangidos (acrescente-o só quando todos os subdomínios funcionarem com HTTPS)")

	CSPAbsent = def("transport.csp.absent",
		"no Content-Security-Policy header: the browser has no second line of defence if the site has a cross-site scripting flaw",
		"não há cabeçalho Content-Security-Policy: se o site tiver uma falha de cross-site scripting (XSS), o browser não tem uma segunda linha de defesa")
	CSPReportOnly = def("transport.csp.report_only",
		"only a Report-Only policy is sent: violations are reported but nothing is blocked",
		"só é enviada uma política Report-Only: as violações são comunicadas, mas nada é bloqueado")
	CSPEmpty = def("transport.csp.empty",
		"the policy is empty, so it restricts nothing",
		"a política está vazia, por isso não restringe nada")
	CSPUnsafeInline = def("transport.csp.unsafe_inline",
		"scripts may run inline ('unsafe-inline'), which defeats the main protection of CSP",
		"são permitidos scripts escritos na própria página ('unsafe-inline'), o que anula a principal proteção da CSP")
	CSPUnsafeEval = def("transport.csp.unsafe_eval",
		"scripts may use eval ('unsafe-eval')",
		"os scripts podem usar eval ('unsafe-eval'), isto é, executar texto como código")
	CSPAnyHost = def("transport.csp.any_host",
		"scripts may be loaded from any host (*)",
		"podem ser carregados scripts de qualquer servidor (*)")
)
