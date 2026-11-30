package message

// Routing (BGP, RPKI, geolocation).
var (
	RoutingDisabled = def("routing.disabled",
		"skipped: routing data source disabled (--no-routing)",
		"não foi feita: a fonte de dados de encaminhamento está desligada (--no-routing)")
	RoutingResolveFailed = def("routing.resolve_failed",
		"could not resolve the addresses of the domain (%d failed DNS lookup(s))",
		"não foi possível obter os endereços do domínio (consultas DNS falhadas: %d)")
	RoutingNoAddress = def("routing.no_address",
		"the domain has no public A or AAAA address to look up",
		"o domínio não tem nenhum endereço público (A ou AAAA) para consultar")
	RoutingNoAddressSkipped = def("routing.no_address_skipped",
		"the domain has no public A or AAAA address to look up (%d non-public address(es) were not sent to RIPEstat)",
		"o domínio não tem nenhum endereço público (A ou AAAA) para consultar (endereços não públicos que não foram enviados ao RIPEstat: %d)")
	RoutingTruncated = def("routing.truncated",
		"limited to the first %d public addresses",
		"limitado aos primeiros %d endereços públicos")
	RoutingSkipped = def("routing.skipped",
		"%d non-public address(es) were not sent to RIPEstat.",
		"Endereços não públicos que não foram enviados ao RIPEstat: %d.")
	RoutingTruncatedSkipped = def("routing.truncated_skipped",
		"limited to the first %d public addresses. %d non-public address(es) were not sent to RIPEstat.",
		"limitado aos primeiros %d endereços públicos. Endereços não públicos que não foram enviados ao RIPEstat: %d.")
	RoutingGeoApproximate = def("routing.geo_approximate",
		"approximate (MaxMind GeoLite through RIPEstat); it says where an address is registered or routed, not where data is stored",
		"localização aproximada (MaxMind GeoLite, através do RIPEstat); indica onde o endereço está registado ou por onde é encaminhado, não onde os dados são guardados")
	RoutingNoPrefix = def("routing.no_prefix",
		"no announced prefix to validate",
		"não há nenhum prefixo anunciado para validar")
	RoutingRPKIIncomplete = def("routing.rpki_incomplete",
		"RPKI validation incomplete",
		"a validação RPKI ficou incompleta")
	RoutingLookupsFailed = def("routing.lookups_failed",
		"incomplete: some lookups failed",
		"resultado incompleto: algumas consultas falharam")
	RoutingWithFailures = defSame("routing.with_failures", "%s: %s")
	RoutingMoreFailures = def("routing.more_failures",
		"and %d more",
		"e mais %d")
)

// RoutingFailure and RoutingGeoFailure name what a failed lookup was about; the
// reason is the error as it came.
var (
	RoutingFailure    = defSame("routing.failure", "%s: %s")
	RoutingGeoFailure = def("routing.geo_failure",
		"%s geo: %s",
		"%s (geolocalização): %s")
)
