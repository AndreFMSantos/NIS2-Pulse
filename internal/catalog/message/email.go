package message

// MX and subdomains.
var (
	MXReceives = def("email.mx.receives",
		"the domain receives email, so SPF, DMARC and MTA-STS matter for it",
		"o domínio recebe email, por isso o SPF, o DMARC e o MTA-STS são relevantes para ele")
	MXNull = def("email.mx.null",
		"the domain declares with a null MX (RFC 7505) that it does not receive email",
		"o domínio declara, com um MX nulo (RFC 7505), que não recebe email")
	MXNullMixed = def("email.mx.null_mixed",
		"the domain publishes a null MX (.) together with other MX records, which RFC 7505 §3 forbids",
		"o domínio publica um MX nulo (.) juntamente com outros registos MX, o que a RFC 7505 §3 proíbe")
	MXNone = def("email.mx.none",
		"no MX record: senders fall back to the A/AAAA record of the domain (RFC 5321 §5.1). If the domain neither receives nor sends email, publish a null MX (MX 0 ., RFC 7505) to say so",
		"não há registo MX: quem envia email tenta entregá-lo no endereço A/AAAA do domínio (RFC 5321 §5.1). Se o domínio não recebe nem envia email, publique um MX nulo (MX 0 ., RFC 7505) para o dizer")
	MXLookupsFailed = def("email.mx.lookups_failed",
		"the A and AAAA lookups of the mail hosts failed",
		"as consultas A e AAAA dos servidores de email falharam")
	MXLookupsFailedFor = def("email.mx.lookups_failed_for",
		"the A and AAAA lookups of %s failed",
		"as consultas A e AAAA de %s falharam")
	MXNoneResolves = def("email.mx.none_resolves",
		"none of the mail hosts named by the MX records resolves to an address: senders cannot deliver mail to this domain (RFC 5321 §5.1)",
		"nenhum dos servidores de email indicados nos registos MX tem um endereço: não é possível entregar email a este domínio (RFC 5321 §5.1)")
	MXSomeResolve = def("email.mx.some_do_not_resolve",
		"some mail hosts named by the MX records do not resolve: mail still arrives through the others, but redundancy is lost and senders may queue or bounce messages",
		"alguns servidores de email indicados nos registos MX não têm endereço: o email continua a chegar pelos outros, mas perde-se redundância e quem envia pode atrasar ou devolver mensagens")
	MXAlias = def("email.mx.alias",
		"an MX record points to an alias (CNAME), which RFC 2181 §10.3 forbids; many servers cope, some do not",
		"um registo MX aponta para um alias (CNAME), o que a RFC 2181 §10.3 proíbe; muitos servidores lidam com isso, outros não")
	MXAllResolve = def("email.mx.all_resolve",
		"every mail host named by the MX records resolves to an address",
		"todos os servidores de email indicados nos registos MX têm um endereço")

	SubdomainIsDomain = def("email.subdomains.is_domain",
		"%q is the domain itself: list only subdomains",
		"%q é o próprio domínio: indique só subdomínios")
	SubdomainIsAddress = def("email.subdomains.is_address",
		"%q is an IP address: list subdomain names",
		"%q é um endereço IP: indique nomes de subdomínios")
	SubdomainInvalid = def("email.subdomains.invalid",
		"invalid subdomain %q: %v",
		"subdomínio inválido %q: %v")
	SubdomainTooMany = def("email.subdomains.too_many",
		"at most %d subdomains per scan, got %d",
		"são analisados no máximo %d subdomínios por análise, e foram indicados %d")
	SubdomainLookupsFailed = def("email.subdomains.lookups_failed",
		"the MX lookups of the subdomains failed",
		"as consultas MX dos subdomínios falharam")
	SubdomainNoMX = def("email.subdomains.no_mx",
		"none of the subdomains examined declares an MX record",
		"nenhum dos subdomínios analisados tem um registo MX")
	SubdomainHostsUnresolved = def("email.subdomains.hosts_unresolved",
		"the mail hosts of the subdomains could not be resolved",
		"não foi possível obter os endereços dos servidores de email dos subdomínios")
	SubdomainFail = def("email.subdomains.fail",
		"a subdomain declares an MX whose mail hosts do not resolve: mail sent to it cannot be delivered",
		"um subdomínio tem um MX cujos servidores de email não têm endereço: o email enviado para ele não pode ser entregue")
	SubdomainWarn = def("email.subdomains.warn",
		"a subdomain declares an MX with a mail host that does not resolve or is an alias (CNAME)",
		"um subdomínio tem um MX com um servidor de email sem endereço ou que é um alias (CNAME)")
	SubdomainPass = def("email.subdomains.pass",
		"the mail hosts of every subdomain with an MX resolve to an address",
		"os servidores de email de todos os subdomínios com MX têm um endereço")
)

// SPF.
var (
	SPFMultiple = def("email.spf.multiple",
		"multiple SPF records: receivers must treat this as a permanent error (RFC 7208 §4.5)",
		"há vários registos SPF: quem recebe o email tem de tratar isto como um erro permanente (RFC 7208 §4.5)")
	SPFNullMXConflict = def("email.spf.nullmx_conflict",
		"the domain publishes a null MX (.) saying it receives no mail, yet its SPF record authorises senders (RFC 7505 §4.2 advises against publishing a null MX for sending domains)",
		"o domínio publica um MX nulo (.) a indicar que não recebe email, mas o seu registo SPF autoriza remetentes (a RFC 7505 §4.2 desaconselha publicar um MX nulo em domínios que enviam email)")
	SPFAbsentNoMail = def("email.spf.absent_no_mail",
		`the domain does not receive email and publishes no SPF record: publish "v=spf1 -all" so that nobody can send mail in its name`,
		`o domínio não recebe email e não publica registo SPF: publique "v=spf1 -all" para indicar que ninguém está autorizado a enviar email em seu nome`)
	SPFAbsent = def("email.spf.absent",
		"no SPF record published",
		"não há nenhum registo SPF publicado")
	SPFNoAll = def("email.spf.no_all",
		`the record has no "all" mechanism (and no redirect): unlisted senders get neutral, as if it ended in ?all (RFC 7208 §4.7)`,
		`o registo não tem o mecanismo "all" (nem redirect): os remetentes não listados ficam com neutral, como se terminasse em ?all (RFC 7208 §4.7)`)
	SPFHardFail = def("email.spf.hard_fail",
		"hard fail (-all)",
		"rejeição (-all): os outros remetentes não estão autorizados")
	SPFSoftFail = def("email.spf.soft_fail",
		"soft fail (~all): a weak statement; receivers should not reject on it alone (RFC 7208 §8.5)",
		"falha suave (~all): uma declaração fraca; quem recebe não deve rejeitar só com base nela (RFC 7208 §8.5)")
	SPFNeutral = def("email.spf.neutral",
		"neutral (?all): no assertion about unlisted senders; receivers must treat it like no SPF (RFC 7208 §8.2)",
		"neutro (?all): nada se afirma sobre os remetentes não listados; quem recebe tem de o tratar como se não houvesse SPF (RFC 7208 §8.2)")
	SPFPassAll = def("email.spf.pass_all",
		"+all (or bare all): every sender is authorised",
		"+all (ou all sem sinal): qualquer remetente fica autorizado")
	SPFEveryAddress = def("email.spf.every_address",
		"%s matches every address, so any sender is authorised whatever follows",
		"%s abrange todos os endereços, por isso qualquer remetente fica autorizado, diga o resto o que disser")
	SPFTooManyLookups = def("email.spf.too_many_lookups",
		"more than %d DNS lookups: receivers must treat this as a permanent error (RFC 7208 §4.6.4)",
		"mais de %d consultas DNS: quem recebe o email tem de tratar isto como um erro permanente (RFC 7208 §4.6.4)")
	SPFPtr = def("email.spf.ptr",
		"the ptr mechanism should not be published: it is slow and unreliable (RFC 7208 §5.5)",
		"o mecanismo ptr não deve ser publicado: é lento e pouco fiável (RFC 7208 §5.5)")
	SPFLookupCount = def("email.spf.lookup_count",
		"%d of %d DNS lookups",
		"%d de %d consultas DNS")
	SPFLoop = def("email.spf.loop",
		"include/redirect loop via %s",
		"há um ciclo de include/redirect que passa por %s")
	SPFTargetAbsent = def("email.spf.target_absent",
		"%s has no SPF record (permanent error, RFC 7208 §5.2)",
		"%s não tem registo SPF (erro permanente, RFC 7208 §5.2)")
	SPFUnknownMechanism = def("email.spf.unknown_mechanism",
		"syntax error at %q: not a mechanism of RFC 7208; receivers return a permanent error and ignore the whole record (RFC 7208 §4.6)",
		"erro de sintaxe em %q: não é um mecanismo da RFC 7208; quem recebe dá erro permanente e ignora o registo inteiro (RFC 7208 §4.6)")
	SPFBadTerm = def("email.spf.bad_term",
		"syntax error at %q: the term is malformed; receivers return a permanent error and ignore the whole record (RFC 7208 §4.6)",
		"erro de sintaxe em %q: o termo está mal formado; quem recebe dá erro permanente e ignora o registo inteiro (RFC 7208 §4.6)")
	SPFDuplicateModifier = def("email.spf.duplicate_modifier",
		"the %s modifier appears more than once: a syntax error, so receivers return a permanent error (RFC 7208 §6 and §4.6)",
		"o modificador %s aparece mais do que uma vez: é erro de sintaxe, por isso quem recebe dá erro permanente (RFC 7208 §6 e §4.6)")
	SPFTargetSyntax = def("email.spf.target_syntax",
		"the SPF record of %s has a syntax error at %q (permanent error, RFC 7208 §4.6)",
		"o registo SPF de %s tem um erro de sintaxe em %q (erro permanente, RFC 7208 §4.6)")
	SPFVoidLookups = def("email.spf.void_lookups",
		"%d DNS lookups return no answer or a non-existent name (void lookups); RFC 7208 §4.6.4 says to allow at most %d, and receivers that apply it return a permanent error",
		"%d consultas DNS não têm resposta ou dão nome inexistente (consultas vazias); a RFC 7208 §4.6.4 diz para aceitar no máximo %d, e quem recebe e aplica esse limite dá erro permanente")
	SPFTooManyMX = def("email.spf.too_many_mx",
		"the mx mechanism for %s has %d mail hosts: evaluating it needs more than 10 address lookups, a permanent error (RFC 7208 §4.6.4)",
		"o mecanismo mx de %s tem %d servidores de email: avaliá-lo pede mais de 10 consultas de endereços, o que é erro permanente (RFC 7208 §4.6.4)")
	SPFTargetMultiple = def("email.spf.target_multiple",
		"%s publishes multiple SPF records (permanent error)",
		"%s publica vários registos SPF (erro permanente)")
	SPFIP4Unmatched = def("email.spf.ip4_unmatched",
		"this is correct if mail leaves through another server, and a mistake if it was meant to be the mail server of the domain: confirm the real sending address in the headers of a message you sent",
		"está certo se o email sai por outro servidor, e é um erro se o objetivo era indicar o servidor de email do domínio: confirme o endereço real de envio nos cabeçalhos de uma mensagem que tenha enviado")
)

// DMARC.
var (
	DMARCMultiple = def("email.dmarc.multiple",
		"multiple DMARC records: receivers discard them all (RFC 9989 section 4.10)",
		"há vários registos DMARC: quem recebe o email ignora-os todos (RFC 9989, secção 4.10)")
	DMARCInherited = def("email.dmarc.inherited",
		"inherited from %s (found by the DNS Tree Walk, RFC 9989 section 4.10)",
		"herdado de %s (encontrado ao subir na árvore do DNS, RFC 9989, secção 4.10)")
	DMARCAbsentNoMail = def("email.dmarc.absent_no_mail",
		`the domain does not receive email and publishes no DMARC record: the common practice is to publish "v=DMARC1; p=reject;" to ask that mail claiming to come from it be rejected (RFC 9989 does not require it)`,
		`o domínio não recebe email e não publica registo DMARC: a prática comum é publicar "v=DMARC1; p=reject;" para pedir que o email que diga vir deste domínio seja rejeitado (a RFC 9989 não o exige)`)
	DMARCAbsent = def("email.dmarc.absent",
		"no DMARC record published",
		"não há nenhum registo DMARC publicado")
	DMARCNoPolicyTag = def("email.dmarc.no_policy_tag",
		"the p tag is missing: receivers treat the record as p=none (RFC 9989 section 4.7), so it only monitors",
		"falta a etiqueta p: quem recebe o email trata o registo como p=none (RFC 9989, secção 4.7), por isso só monitoriza")
	DMARCBadPolicyAsNone = def("email.dmarc.bad_policy_as_none",
		"the p tag has an invalid value; because rua is present, receivers act as if the record said p=none (RFC 9989 section 4.10.1)",
		"a etiqueta p tem um valor inválido; como há rua, quem recebe o email age como se o registo dissesse p=none (RFC 9989, secção 4.10.1)")
	DMARCBadPolicyIgnored = def("email.dmarc.bad_policy_ignored",
		"the p tag has an invalid value and there is no valid rua: receivers apply no DMARC processing to the domain's mail (RFC 9989 section 4.10.1)",
		"a etiqueta p tem um valor inválido e não há rua válido: quem recebe o email não aplica o DMARC ao correio do domínio (RFC 9989, secção 4.10.1)")
	DMARCVersionCase = def("email.dmarc.version_case",
		"a record with v=%s was found, but the version value is case sensitive and must be DMARC1: receivers ignore the whole record (RFC 9989 section 4.7)",
		"foi encontrado um registo com v=%s, mas o valor da versão distingue maiúsculas e tem de ser DMARC1: quem recebe o email ignora o registo inteiro (RFC 9989, secção 4.7)")
	DMARCMonitorOnly = def("email.dmarc.monitor_only",
		"%s=none: monitoring only; DMARC asks receivers for no action, so spoofed mail is left to each receiver's own filters",
		"%s=none: é só monitorização; o DMARC não pede nenhuma ação a quem recebe, por isso o email falsificado fica entregue aos filtros de cada recetor")
	DMARCPolicyValue = defSame("email.dmarc.policy_value", "%s=%s")
	DMARCTesting     = def("email.dmarc.testing",
		"t=y: test mode, receivers are asked to apply one level below p=%s (RFC 9989 section 4.7); remove it when the rollout is over",
		"t=y: modo de teste; pede-se a quem recebe que aplique um nível abaixo de p=%s (RFC 9989, secção 4.7); retire-o quando a implementação terminar")
	DMARCFullyApplied = def("email.dmarc.fully_applied",
		"the policy applies to every message that fails DMARC",
		"a política aplica-se a todas as mensagens que falham o DMARC")
	DMARCPctRemoved = def("email.dmarc.pct_removed",
		"RFC 9989 removed the pct tag, so receivers that follow it ignore it, while older ones still apply it",
		"a RFC 9989 retirou a etiqueta pct: os sistemas que a seguem ignoram-na, mas os mais antigos ainda a aplicam")
	DMARCPctInvalid = def("email.dmarc.pct_invalid",
		"pct has an invalid value: %s; %s",
		"a etiqueta pct tem um valor inválido: %s; %s")
	DMARCPctPartial = def("email.dmarc.pct_partial",
		"pct=%[1]s: policy applies to only %[1]s%% of messages on receivers that still honour it; %[2]s (use t=y for testing)",
		"pct=%[1]s: nos sistemas que ainda a respeitam, a política aplica-se só a %[1]s%% das mensagens; %[2]s (para testar, use t=y)")
	DMARCPctDefault = def("email.dmarc.pct_default",
		"pct=100 is the default; %s",
		"pct=100 é o valor por omissão; %s")
	DMARCNoReports = def("email.dmarc.no_reports",
		"no aggregate reports (rua) requested, so spoofing attempts stay invisible",
		"não são pedidos relatórios agregados (rua), por isso as tentativas de falsificação passam despercebidas")
)

// DKIM.
var (
	DKIMNoSelector = def("email.dkim.no_selector",
		"no DKIM selector given (--dkim-selector): selectors cannot be discovered from DNS, find yours in the s= tag of the DKIM-Signature header of a message the domain sent",
		"não foi indicado nenhum seletor DKIM (--dkim-selector): os seletores não se descobrem pelo DNS; encontre o seu na etiqueta s= do cabeçalho DKIM-Signature de uma mensagem enviada pelo domínio")
	DKIMTooManySelectors = def("email.dkim.too_many_selectors",
		"too many DKIM selectors (%d): at most %d are checked per scan",
		"foram indicados demasiados seletores DKIM (%d): em cada análise são verificados no máximo %d")
	DKIMInvalidSelector = def("email.dkim.invalid_selector",
		"invalid selector %q: use letters, digits, hyphens and dots",
		"seletor inválido %q: use letras, algarismos, hífenes e pontos")
	DKIMNoKey = def("email.dkim.no_key",
		"no DKIM key published at %s: mail signed with this selector cannot be verified",
		"não há nenhuma chave DKIM publicada em %s: o email assinado com este seletor não pode ser verificado")
	DKIMSeveralRecords = def("email.dkim.several_records",
		"several TXT records at %s: a DKIM key must be a single record",
		"há vários registos TXT em %s: uma chave DKIM tem de ser um único registo")
	DKIMBadVersion = def("email.dkim.bad_version",
		"the v tag is %q, expected DKIM1",
		"a etiqueta v é %q; o valor esperado é DKIM1")
	DKIMBadKeyType = def("email.dkim.bad_key_type",
		"unsupported key type k=%s (expected rsa or ed25519)",
		"tipo de chave não suportado k=%s (esperado: rsa ou ed25519)")
	DKIMNoPTag = def("email.dkim.no_p_tag",
		"the record has no p tag, so it carries no public key",
		"o registo não tem a etiqueta p, por isso não contém nenhuma chave pública")
	DKIMRevoked = def("email.dkim.revoked",
		"the key is revoked (empty p tag): mail signed with it fails verification",
		"a chave está revogada (etiqueta p vazia): o email assinado com ela falha a verificação")
	DKIMBadBase64 = def("email.dkim.bad_base64",
		"the p tag is not valid base64",
		"o conteúdo da etiqueta p não é base64 válido")
	DKIMOnlySHA1 = def("email.dkim.only_sha1",
		"h=%s allows only SHA-1, which receivers must not accept (RFC 8301)",
		"h=%s só permite SHA-1, que quem recebe o email não pode aceitar (RFC 8301)")
	DKIMTesting = def("email.dkim.testing",
		"t=y marks the key as being tested: verifiers must not treat a failed signature as an error, so it protects nothing yet",
		"t=y marca a chave como estando em teste: quem verifica não pode tratar uma assinatura falhada como erro, por isso ainda não protege nada")
	DKIMEd25519Size = def("email.dkim.ed25519_size",
		"an Ed25519 public key is 32 bytes (RFC 8463), this one is %d",
		"uma chave pública Ed25519 tem 32 bytes (RFC 8463); esta tem %d")
	DKIMRSATooShort = def("email.dkim.rsa_too_short",
		"the RSA modulus is %d bits: keys under 1024 bits can be broken and receivers must not accept them (RFC 8301)",
		"a chave RSA tem %d bits: as chaves com menos de 1024 bits podem ser quebradas, e quem recebe o email não as pode aceitar (RFC 8301)")
	DKIMRSABelowRecommended = def("email.dkim.rsa_below_recommended",
		"the RSA modulus is %d bits: acceptable but below the recommended 2048 bits",
		"a chave RSA tem %d bits: é aceitável, mas fica abaixo dos 2048 bits recomendados")
	DKIMBadSPKI = def("email.dkim.bad_spki",
		"the p tag is not a valid SubjectPublicKeyInfo",
		"o conteúdo da etiqueta p não é uma chave pública num formato válido (SubjectPublicKeyInfo)")
	DKIMNotRSA = def("email.dkim.not_rsa",
		"the p tag does not hold an RSA public key although k=rsa",
		"a etiqueta p não contém uma chave pública RSA, apesar de k=rsa")
	DKIMMalformedRSA = def("email.dkim.malformed_rsa",
		"the p tag holds a malformed RSA public key",
		"a etiqueta p contém uma chave pública RSA mal formada")
)

// TLS-RPT.
var (
	TLSRPTNoMail = def("email.tlsrpt.no_mail",
		"the domain does not receive email, so TLS reports do not apply",
		"o domínio não recebe email, por isso os relatórios TLS não se aplicam")
	TLSRPTMissingWithSTS = def("email.tlsrpt.missing_with_sts",
		"MTA-STS is published but there is no TLS-RPT record: you will not learn when the policy blocks or fails to protect mail",
		"há MTA-STS publicado, mas não há registo TLS-RPT: não saberá quando a política bloqueia email ou não o consegue proteger")
	TLSRPTMissing = def("email.tlsrpt.missing",
		"no TLS-RPT record; it becomes useful together with MTA-STS",
		"não há registo TLS-RPT; passa a ser útil em conjunto com o MTA-STS")
	TLSRPTMultiple = def("email.tlsrpt.multiple",
		"multiple TLS-RPT records: senders ignore them all (RFC 8460 §3)",
		"há vários registos TLS-RPT: quem envia email ignora-os todos (RFC 8460 §3)")
	TLSRPTBadRUA = def("email.tlsrpt.bad_rua",
		"the record needs a rua tag with at least one mailto: or https: destination",
		"o registo precisa de uma etiqueta rua com pelo menos um destino mailto: ou https:")
)
