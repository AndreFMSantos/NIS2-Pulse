package message

// CAA.
var (
	CAAInherited = def("dns.caa.inherited",
		"CAA RRset found at %s and inherited by %s",
		"os registos CAA estão em %s e aplicam-se também a %s")
	CAAAbsent = def("dns.caa.absent",
		"no CAA record: any certificate authority may issue certificates for this domain",
		"não há registo CAA: qualquer autoridade de certificação pode emitir certificados para este domínio")
	CAANoIssueProperty = def("dns.caa.no_issue_property",
		"no issue property: the records do not restrict which CAs may issue certificates",
		"não há nenhuma propriedade issue: os registos não limitam que autoridades de certificação podem emitir certificados")
	CAAOnlyIssuewild = def("dns.caa.only_issuewild",
		"only issuewild: only wildcard certificates are restricted, any CA may issue certificates for the other names",
		"só há issuewild: o limite aplica-se apenas aos certificados wildcard (*.domínio); para os outros nomes, qualquer autoridade de certificação pode emitir")
	CAAOnlyWildcard = def("dns.caa.only_wildcard",
		"no CA may issue for plain names: only wildcard certificates may be issued, by the CAs that issuewild names",
		"nenhuma autoridade de certificação pode emitir para nomes simples: só podem ser emitidos certificados wildcard (*.domínio), pelas autoridades indicadas em issuewild")
	CAANobody = def("dns.caa.nobody",
		"no CA is authorised to issue certificates for this domain",
		"nenhuma autoridade de certificação está autorizada a emitir certificados para este domínio")
	CAANoIodef = def("dns.caa.no_iodef",
		"no iodef contact: CAs cannot report certificate requests that violate the policy",
		"não há contacto iodef: as autoridades de certificação não têm para onde avisar de pedidos de certificado que violam a política")
	CAACriticalUnknown = def("dns.caa.critical_unknown",
		"a CAA record marks an unknown property tag as critical (%s): CAs MUST NOT issue any certificate for this domain (RFC 8659 §4.1)",
		"um registo CAA marca uma propriedade desconhecida como crítica (%s): nenhuma autoridade de certificação pode emitir certificados para este domínio (RFC 8659 §4.1)")
	CAAMalformedIssue = def("dns.caa.malformed_issue",
		"malformed CAA issue/issuewild value (%s): RFC 8659 §4.2 treats it as authorising no CA",
		"valor inválido no registo CAA issue/issuewild (%s): a RFC 8659 §4.2 trata-o como se não autorizasse nenhuma autoridade de certificação")
)

// DNSSEC verdicts.
var (
	DNSSECChainValid = def("dns.dnssec.chain_valid",
		"chain of trust validated from the root trust anchors",
		"a cadeia de confiança foi validada desde as chaves de confiança da raiz do DNS")
	DNSSECUnsignedTLD = def("dns.dnssec.unsigned_tld",
		"the TLD %s is not DNSSEC-signed, so no domain below it can be: %s",
		"o domínio de topo %s não está assinado com DNSSEC, por isso nenhum domínio abaixo dele pode estar: %s")
	DNSSECReason = defSame("dns.dnssec.reason", "%s: %s")

	DNSSECForbiddenSigning = def("dns.dnssec.forbidden_signing",
		"%s must not be used to sign a zone (IANA registry; RFC 9905 for the SHA-1 algorithms)",
		"o algoritmo %s não pode ser usado para assinar uma zona (registo da IANA; RFC 9905 para os algoritmos com SHA-1)")
	DNSSECRSASHA512 = def("dns.dnssec.rsasha512",
		"RSASHA512 is not recommended for signing (IANA registry)",
		"o RSASHA512 não é recomendado para assinar (registo da IANA)")
	DNSSECForbiddenDigest = def("dns.dnssec.forbidden_digest",
		"a DS record uses a %s digest, which must not be used for delegation (IANA registry)",
		"um registo DS usa um resumo %s, que não pode ser usado na delegação (registo da IANA)")
	DNSSECForbiddenDigestSpare = def("dns.dnssec.forbidden_digest_spare",
		"a DS record uses a %s digest, which must not be used for delegation (IANA registry): remove it, the other DS digest is enough",
		"um registo DS usa um resumo %s, que não pode ser usado na delegação (registo da IANA): remova-o, o outro resumo DS é suficiente")

	DNSSECExpiresSoon = def("dns.dnssec.expires_soon",
		"signatures expire in %s: if the zone is not re-signed soon, validating resolvers will reject the domain",
		"as assinaturas expiram daqui a %s: se a zona não voltar a ser assinada em breve, os servidores DNS que validam DNSSEC passam a rejeitar o domínio")
	DNSSECValidFor = def("dns.dnssec.valid_for",
		"signatures valid for another %d days",
		"as assinaturas são válidas por mais %d dias")
)

// Reasons given by the DNSSEC validator.
var (
	RRsetOf = def("dns.validator.rrset_of",
		"%s RRset of %s",
		"conjunto de registos %s de %s")
	DNSSECNoDS = def("dns.validator.no_ds",
		"%s publishes no DS record for %s: the delegation is not signed",
		"a zona %s não publica nenhum registo DS para %s: a delegação não está assinada")
	DNSSECNoDNSKEY = def("dns.validator.no_dnskey",
		"a DS record exists for %s but the zone publishes no DNSKEY",
		"existe um registo DS para %s, mas a zona não publica nenhum registo DNSKEY (chave)")
	DNSSECNoRootDNSKEY = def("dns.validator.no_root_dnskey",
		"the resolver returned no DNSKEY for the root zone; use a DNSSEC-aware resolver (--resolver)",
		"o servidor DNS consultado não devolveu as chaves (DNSKEY) da raiz; use um que suporte DNSSEC (--resolver)")
	DNSSECAnchorMismatch = def("dns.validator.anchor_mismatch",
		"none of the root DNSKEY records matches the built-in trust anchors; nis2-pulse may be out of date",
		"nenhuma das chaves (DNSKEY) da raiz corresponde às chaves de confiança incluídas no programa; o nis2-pulse pode estar desatualizado")
	DNSSECDSMismatch = def("dns.validator.ds_mismatch",
		"none of the DNSKEY records of %s matches a DS record published by its parent",
		"nenhuma das chaves (DNSKEY) de %s corresponde a um registo DS publicado pela zona acima")
	DNSSECSigExpired = def("dns.validator.sig_expired",
		"the RRSIG over the %s has expired",
		"a assinatura (RRSIG) do %s expirou")
	DNSSECSigNotYetValid = def("dns.validator.sig_not_yet_valid",
		"the RRSIG over the %s is not yet valid",
		"a assinatura (RRSIG) do %s ainda não é válida")
	DNSSECSigInvalid = def("dns.validator.sig_invalid",
		"the RRSIG signature over the %s does not verify",
		"a assinatura (RRSIG) do %s não passa na verificação")
	DNSSECSigUnsupported = def("dns.validator.sig_unsupported",
		"the %s is signed with an algorithm nis2-pulse cannot verify",
		"o %s está assinado com um algoritmo que o nis2-pulse não consegue verificar")
	DNSSECSigMissing = def("dns.validator.sig_missing",
		"no usable RRSIG over the %s by a key the parent vouches for",
		"não há nenhuma assinatura (RRSIG) utilizável do %s feita por uma chave que a zona acima reconheça")
	DNSQueryFailed = def("dns.validator.query_failed",
		"DNS query for %s failed: %v",
		"a consulta DNS de %s falhou: %v")
)
