package message

// Messages shared by several areas, and those of the engine.
var (
	CheckSkippedPassive = def("common.skipped_passive",
		"skipped: requires --active",
		"não foi feita: precisa de --active")
	CheckPanicked = def("common.check_panicked",
		"check panicked: %v",
		"a verificação falhou com um erro interno: %v")
	CheckNoResult = def("common.check_no_result",
		"check returned no result",
		"a verificação não devolveu nenhum resultado")
	CheckTimedOut = def("common.check_timed_out",
		"check timed out after %s",
		"a verificação excedeu o tempo limite de %s")
	CheckCancelled = def("common.check_cancelled",
		"check cancelled",
		"a verificação foi cancelada")
	ResolverRcode = def("common.resolver_rcode",
		"resolver returned rcode %d for %s %s",
		"o servidor DNS consultado (resolver) respondeu com o código de erro %d à pergunta %s %s")
)
