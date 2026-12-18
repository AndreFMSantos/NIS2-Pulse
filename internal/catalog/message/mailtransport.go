package message

// MTA-STS.
var (
	MTASTSNotApplicable = def("email.mtasts.not_applicable",
		"the domain does not receive email, so MTA-STS does not apply",
		"o domínio não recebe email, por isso o MTA-STS não se aplica")
	MTASTSNoRecord = def("email.mtasts.no_record",
		"no MTA-STS record: mail delivered to this domain can be downgraded to unencrypted SMTP by an attacker on the network",
		"não há registo MTA-STS: um atacante na rede pode forçar o email enviado para este domínio a seguir por SMTP sem cifra")
	MTASTSMultiple = def("email.mtasts.multiple",
		"multiple MTA-STS records: senders assume the domain has no MTA-STS policy (RFC 8461 §3.1)",
		"há vários registos MTA-STS: quem envia email assume que o domínio não tem política MTA-STS (RFC 8461 §3.1)")
	MTASTSBadID = def("email.mtasts.bad_id",
		"the record has a missing or invalid id (1 to 32 letters or digits)",
		"falta o id do registo, ou é inválido (o esperado são 1 a 32 letras ou algarismos)")
	MTASTSNotFetchedNoMail = def("email.mtasts.not_fetched_no_mail",
		"the domain does not receive email: policy not fetched",
		"o domínio não recebe email: a política não foi descarregada")
	MTASTSNotFetchedRecords = def("email.mtasts.not_fetched_records",
		"the domain publishes %d MTA-STS records: policy not fetched (see %s)",
		"número de registos MTA-STS publicados pelo domínio: %d; a política não foi descarregada (ver %s)")
	MTASTSInvalidPolicy = def("email.mtasts.invalid_policy",
		"invalid policy: %s",
		"política inválida: %s")
	MTASTSFetched = def("email.mtasts.fetched",
		"policy fetched and valid",
		"a política foi descarregada e é válida")
	MTASTSRedirect = def("email.mtasts.redirect",
		"the server answered with a redirect (HTTP %d); policies must be served directly, redirects are not allowed (RFC 8461 §3.3)",
		"o servidor respondeu com um redirecionamento (HTTP %d); a política tem de ser entregue diretamente, e os redirecionamentos não são permitidos (RFC 8461 §3.3)")
	MTASTSBadStatus = def("email.mtasts.bad_status",
		"the policy URL answered HTTP %d instead of 200",
		"o endereço da política respondeu HTTP %d em vez de 200")
	MTASTSReadFailed = def("email.mtasts.read_failed",
		"reading the policy failed: %v",
		"a leitura da política falhou: %v")
	MTASTSTooLarge = def("email.mtasts.too_large",
		"the policy is larger than the 64 KiB that RFC 8461 §3.3 suggests as a limit, so senders that apply it will ignore the policy; reading stopped after %d bytes and mode and mx were not evaluated",
		"a política tem mais do que os 64 KiB que o RFC 8461 §3.3 sugere como limite, por isso os remetentes que o aplicam ignoram-na; a leitura parou ao fim de %d bytes e o modo e os mx não foram avaliados")
	MTASTSContentType = def("email.mtasts.content_type",
		"the policy is served as %q instead of text/plain",
		"a política é entregue com o tipo %q em vez de text/plain")
	MTASTSCertUntrusted = def("email.mtasts.cert_untrusted",
		"the certificate of %s is not issued by a trusted authority",
		"o certificado de %s não foi emitido por uma autoridade de confiança")
	MTASTSCertName = def("email.mtasts.cert_name",
		"the certificate is not valid for %s",
		"o certificado não é válido para %s")
	MTASTSCertNotYetValid = def("email.mtasts.cert_not_yet_valid",
		"the certificate of %s is not yet valid",
		"o certificado de %s ainda não é válido")
	MTASTSCertExpired = def("email.mtasts.cert_expired",
		"the certificate of %s has expired",
		"o certificado de %s expirou")
	MTASTSCertInvalid = def("email.mtasts.cert_invalid",
		"the certificate of %s is invalid: %s",
		"o certificado de %s é inválido: %s")
	MTASTSNoAddress = def("email.mtasts.no_address",
		"%s does not resolve (no A or AAAA record) although the domain publishes an MTA-STS record",
		"%s não tem endereço (nem registo A nem AAAA), apesar de o domínio publicar um registo MTA-STS")
	MTASTSRefused = def("email.mtasts.refused",
		"connection refused on port 443 of %s although the domain publishes an MTA-STS record",
		"a ligação à porta 443 de %s foi recusada, apesar de o domínio publicar um registo MTA-STS")
	MTASTSTimedOut = def("email.mtasts.timed_out",
		"the request to %s timed out",
		"o pedido a %s excedeu o tempo limite")
	MTASTSFetchFailed = def("email.mtasts.fetch_failed",
		"could not fetch the policy: %v",
		"não foi possível descarregar a política: %v")
	MTASTSBadMaxAge = def("email.mtasts.bad_max_age",
		"max_age %q is not a non-negative number of seconds",
		"o valor de max_age %q não é um número de segundos igual ou superior a zero")
	MTASTSBadVersion = def("email.mtasts.bad_version",
		"version is %q, expected STSv1",
		"version é %q; o valor esperado é STSv1")
	MTASTSBadMode = def("email.mtasts.bad_mode",
		"mode is %q, expected enforce, testing or none",
		"mode é %q; os valores esperados são enforce, testing ou none")
	MTASTSNoMaxAge = def("email.mtasts.no_max_age",
		"max_age is missing",
		"falta max_age")
	MTASTSNoMXEntries = def("email.mtasts.no_mx_entries",
		"no mx entries (required unless mode is none)",
		"não há nenhuma entrada mx (é obrigatória, exceto com mode none)")
	MTASTSTesting = def("email.mtasts.testing",
		"testing mode only reports failures; senders still deliver over unauthenticated or unencrypted connections",
		"o modo testing só comunica as falhas; quem envia continua a entregar o email por ligações sem autenticação ou sem cifra")
	MTASTSModeNone = def("email.mtasts.mode_none",
		"mode none disables the policy: it protects nothing",
		"o modo none desativa a política: não protege nada")
	MTASTSUncoveredEnforce = def("email.mtasts.uncovered_enforce",
		"in enforce mode senders refuse to deliver to MX hosts the policy does not list, so mail to them is lost",
		"no modo enforce, quem envia recusa entregar a servidores MX que a política não lista, por isso o email destinado a eles não chega")
	MTASTSUncoveredTesting = def("email.mtasts.uncovered_testing",
		"these MX hosts would be refused as soon as the policy moves to enforce mode",
		"estes servidores MX passariam a ser recusados quando a política mudar para o modo enforce")
	MTASTSShortMaxAge = def("email.mtasts.short_max_age",
		"max_age is under one day: senders cache the policy that long, so protection lapses quickly (weeks are typical)",
		"o max_age é inferior a um dia: é o tempo que quem envia guarda a política, por isso a proteção perde-se depressa (o habitual são semanas)")
	MTASTSMaxAgeTooHigh = def("email.mtasts.max_age_too_high",
		"max_age is %d seconds, above the maximum of %d allowed by RFC 8461 §3.2",
		"o valor max_age é de %d segundos, acima do máximo de %d permitido pela RFC 8461 §3.2")
)

// DANE.
var (
	DANENotApplicable = def("email.dane.not_applicable",
		"the domain does not receive email, so DANE for SMTP does not apply",
		"o domínio não recebe email, por isso o DANE para SMTP não se aplica")
	DANEUnsignedZone = def("email.dane.unsigned_zone",
		"the zone of %s is not DNSSEC-signed: %s",
		"a zona DNS de %s não está assinada com DNSSEC: %s")
	DANEBogus = def("email.dane.bogus",
		"DNSSEC validation of the TLSA records fails (%s: %s): senders that support DANE must not deliver mail to this server until it is fixed",
		"a validação DNSSEC dos registos TLSA falha (%s: %s): quem envia e suporta DANE não pode entregar email a este servidor enquanto isto não for corrigido")
	DANEIgnored = def("email.dane.ignored",
		"TLSA records are published but the zone is not DNSSEC-signed, so senders ignore them and they protect nothing (%s)",
		"há registos TLSA publicados, mas a zona não está assinada com DNSSEC, por isso quem envia ignora-os e não protegem nada (%s)")
	DANENotExamined = def("email.dane.not_examined",
		"the TLSA records of at least one MX host could not be examined",
		"não foi possível analisar os registos TLSA de pelo menos um servidor MX")
	DANEUnused = def("email.dane.unused",
		"no MX host publishes TLSA records: DANE is not used (it is optional; MTA-STS is the alternative for receiving TLS-protected mail)",
		"nenhum servidor MX publica registos TLSA: o DANE não é usado (é opcional; o MTA-STS é a alternativa para receber email protegido por TLS)")
	DANEPartial = def("email.dane.partial",
		"only some MX hosts publish TLSA records: a sender can be steered to a host without DANE, so protection is only as strong as the weakest MX",
		"só alguns servidores MX publicam registos TLSA: quem envia pode ser desviado para um servidor sem DANE, por isso a proteção vale o que valer o MX mais fraco")
	DANEAll = def("email.dane.all",
		"every MX host publishes DNSSEC-authenticated TLSA records",
		"todos os servidores MX publicam registos TLSA autenticados por DNSSEC")
	DANENoneUsable = def("email.dane.none_usable",
		"no TLSA record is usable: senders will insist on TLS but cannot authenticate the server, so DANE gives no protection (RFC 7672 §2.2)",
		"nenhum registo TLSA é utilizável: quem envia vai exigir TLS mas não consegue autenticar o servidor, por isso o DANE não dá proteção (RFC 7672 §2.2)")
	DANESomeUnusable = def("email.dane.some_unusable",
		"some TLSA records are unusable and should be removed or corrected",
		"alguns registos TLSA não são utilizáveis e devem ser removidos ou corrigidos")
	DANEMismatch = def("email.dane.mismatch",
		"senders that use DANE will refuse to deliver mail to %s until the TLSA records and the certificate agree (often a certificate was renewed without updating DNS)",
		"quem usa DANE vai recusar entregar email a %s até os registos TLSA e o certificado voltarem a corresponder (é frequente o certificado ter sido renovado sem atualizar o DNS)")
	DANENoSTARTTLS = def("email.dane.no_starttls",
		"%s publishes DNSSEC-authenticated TLSA records without offering STARTTLS: RFC 7672 §2.2 forbids publishing TLSA records for servers that do not support TLS",
		"%s publica registos TLSA autenticados por DNSSEC sem oferecer STARTTLS: a RFC 7672 §2.2 proíbe publicar registos TLSA para servidores que não suportam TLS")
)

// STARTTLS.
var (
	STBadEHLO = def("email.starttls.bad_ehlo",
		"%q is not a valid EHLO name, so no connection was made",
		"%q não é um nome EHLO válido, por isso não foi feita nenhuma ligação")
	STNoMail = def("email.starttls.no_mail",
		"the domain does not receive email: no mail server was contacted",
		"o domínio não recebe email: não foi contactado nenhum servidor de email")
	STHostNonPublic = def("email.starttls.host_non_public",
		"the host resolves to a non-public address, so nis2-pulse refused to connect (safety rule)",
		"o servidor aponta para um endereço não público, por isso o nis2-pulse recusou ligar-se (regra de segurança)")
	STHostNoAddress = def("email.starttls.host_no_address",
		"the MX host name does not resolve to any address",
		"o nome do servidor MX não tem nenhum endereço")
	STRefused25 = def("email.starttls.refused_25",
		"connection refused on port 25 (the server does not accept mail, or port 25 is filtered)",
		"a ligação à porta 25 foi recusada (o servidor não aceita email, ou a porta 25 está filtrada)")
	STUnreachable = def("email.starttls.unreachable",
		"the network is unreachable from here",
		"não há caminho de rede a partir daqui")
	STConnectTimedOut = def("email.starttls.connect_timed_out",
		"the connection timed out: outbound port 25 is blocked by many ISPs and cloud providers, so this may say nothing about the server",
		"a ligação excedeu o tempo limite: muitos fornecedores de Internet e de cloud bloqueiam a saída pela porta 25, por isso isto pode não dizer nada sobre o servidor")
	STConnectFailed = def("email.starttls.connect_failed",
		"could not connect to port 25: %v",
		"não foi possível ligar à porta 25: %v")
	STReply = def("email.starttls.reply",
		"the server answered %d to %s: %s",
		"o servidor respondeu %d na fase %s: %s")
	STBusy = def("email.starttls.busy",
		"%s (a refusing or busy server is not a verdict on its TLS)",
		"%s (um servidor que recusa ou está ocupado não permite tirar conclusões sobre o TLS)")
	STNotSMTP = def("email.starttls.not_smtp",
		"the server did not speak SMTP: not a valid SMTP reply: %s",
		"o servidor não respondeu em SMTP: resposta SMTP inválida: %s")
	STNoAnswer = def("email.starttls.no_answer",
		"the server did not answer in time",
		"o servidor não respondeu a tempo")
	STDialogueFailed = def("email.starttls.dialogue_failed",
		"SMTP dialogue failed: %v",
		"a conversa SMTP falhou: %v")
	STNoHostTested = def("email.starttls.no_host_tested",
		"no MX host could be tested, so nothing is known about STARTTLS: %s",
		"não foi possível testar nenhum servidor MX, por isso nada se sabe sobre o STARTTLS: %s")
	STSomeUntested = def("email.starttls.some_untested",
		"%d of %d MX hosts could not be tested",
		"não foi possível testar %d de %d servidores MX")
	STHostNotOffered = def("email.starttls.host_not_offered",
		"%s does not offer STARTTLS",
		"%s não oferece STARTTLS")
	STHostRefused = def("email.starttls.host_refused",
		"%s advertises STARTTLS but refuses it (%s)",
		"%s anuncia STARTTLS mas recusa-o (%s)")
	STUnencrypted = def("email.starttls.unencrypted",
		"%s: mail is delivered to it without encryption (or not at all), and senders that require TLS cannot deliver",
		"%s: o email é entregue sem cifra (ou não é entregue), e quem exige TLS não consegue entregar")
	STOldTLS = def("email.starttls.old_tls",
		"the best protocol %s negotiated is older than TLS 1.2 (TLS 1.0 and 1.1 deprecated by RFC 8996, SSL 3.0 by RFC 7568)",
		"o melhor protocolo negociado por %s é anterior ao TLS 1.2 (TLS 1.0 e 1.1 descontinuados pela RFC 8996, SSL 3.0 pela RFC 7568)")
	STHandshakeFailed = def("email.starttls.handshake_failed",
		"the TLS handshake failed after STARTTLS on %s: the server may support only protocols or suites that current clients refuse",
		"a negociação TLS falhou depois do STARTTLS em %s: o servidor pode só suportar protocolos ou conjuntos de cifras que os programas atuais recusam")
	STBadCertificate = def("email.starttls.bad_certificate",
		"most senders accept this (opportunistic TLS), but a sender that enforces MTA-STS or DANE will refuse to deliver to these hosts",
		"a maioria de quem envia aceita isto (TLS oportunista), mas quem aplica MTA-STS ou DANE vai recusar entregar a estes servidores")
)

// Replies that are not valid SMTP.
var (
	SMTPReplyTooLong = def("email.smtp.reply_too_long",
		"the reply is longer than 8 KiB",
		"a resposta tem mais de 8 KiB")
	SMTPLineTooShort = def("email.smtp.line_too_short",
		"line shorter than a reply code",
		"há uma linha mais curta do que um código de resposta")
	SMTPNoCode = def("email.smtp.no_code",
		"the line does not start with a three-digit code",
		"a linha não começa com um código de três algarismos")
	SMTPMixedCodes = def("email.smtp.mixed_codes",
		"the lines of one reply carry different codes",
		"as linhas de uma mesma resposta têm códigos diferentes")
	SMTPBadSeparator = def("email.smtp.bad_separator",
		"the code is not followed by a space or a hyphen",
		"a seguir ao código não vem um espaço nem um hífen")
	SMTPTooManyLines = def("email.smtp.too_many_lines",
		"more than 64 lines in one reply",
		"uma resposta tem mais de 64 linhas")
	SMTPLineTooLong = def("email.smtp.line_too_long",
		"a line is longer than 1024 bytes",
		"há uma linha com mais de 1024 bytes")
)
