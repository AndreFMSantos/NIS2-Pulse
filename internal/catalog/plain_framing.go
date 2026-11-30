package catalog

// plainFraming explains law and non-binding guidance. Keys are SourceKey values.
var plainFraming = map[string]bilingual{
	"Regime jurídico da cibersegurança (anexo ao Decreto-Lei n.º 125/2025), art. 27.º, n.º 1, al. g) | Políticas e procedimentos relativos à utilização de criptografia e, se for caso disso, de cifragem": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes: as medidas, tendo em consideração a sua matriz de risco, abrangem, entre outras áreas, políticas e procedimentos sobre criptografia e, se for caso disso, cifragem (tornar informação ilegível a terceiros). Os n.os 1 e 2 do art. 27.º só produzem efeitos 24 meses após a publicação da regulamentação que o art. 10.º, n.º 2, do decreto-lei refere.",
			Shows:   "O scan só vê de fora sinais técnicos pontuais, como a proteção de ligações, certificados, chaves ou assinaturas publicadas e regras que pedem ligações protegidas. Não vê se existem políticas e procedimentos, o que dizem ou se são aplicados, nem a criptografia usada internamente. Ligar cada resultado a esta alínea é a nossa leitura.",
		},
		EN: Plain{
			Meaning: "For essential and important entities: the measures, taking their risk matrix into account, cover, among other areas, policies and procedures on cryptography and, where appropriate, encryption (making information unreadable to others). Art. 27(1) and (2) only take effect 24 months after publication of the regulation that art. 10(2) of the decree-law refers to.",
			Shows:   "The scan only sees isolated technical signs from outside, such as protection of connections, certificates, published keys or signatures, and rules that ask for protected connections. It cannot see whether policies and procedures exist, what they say or whether they are applied, or the cryptography used internally. Linking each result to this point is our reading.",
		},
	},
	"Diretiva (UE) 2022/2555 (NIS2), art. 21.º, n.º 2, al. h) | Políticas e procedimentos relativos à utilização de criptografia e, se for caso disso, de cifragem": {
		PT: Plain{
			Meaning: "A diretiva manda os Estados-Membros garantirem que as entidades essenciais e importantes tomam medidas adequadas e proporcionadas para gerir riscos. Essas medidas abrangem, pelo menos, vários temas. Um deles são regras e procedimentos sobre o uso de criptografia e, quando for caso disso, de cifragem (tornar a informação ilegível a terceiros).",
			Shows:   "O scan só vê de fora sinais técnicos pontuais, como a proteção de ligações, certificados, chaves ou assinaturas publicadas e regras que pedem ligações protegidas. Não vê se existem políticas e procedimentos, o que dizem ou se são aplicados, nem a criptografia usada internamente. Ligar cada resultado a esta alínea é a nossa leitura.",
		},
		EN: Plain{
			Meaning: "The Directive tells Member States to ensure that essential and important entities take appropriate and proportionate measures to manage risks. These measures cover at least several topics. One is rules and procedures on the use of cryptography and, where appropriate, of encryption (making information unreadable to others).",
			Shows:   "The scan only sees isolated technical signs from outside, such as protection of connections, certificates, published keys or signatures, and rules that ask for protected connections. It cannot see whether policies and procedures exist, what they say or whether they are applied, or the cryptography used internally. Linking each result to this point is our reading.",
		},
	},
	"ENISA, Technical Implementation Guidance v1.0 (junho de 2025), p. 95 (96 do PDF), orientação indicativa e não vinculativa | Consider DNS security good practices": {
		PT: Plain{
			Meaning: "Orientação não vinculativa da ENISA sobre o Regulamento 2024/2690: sugere considerar boas práticas de segurança do DNS. A lista é só exemplificativa: DNSSEC; DNS protetor e cifrar o tráfego DNS interno e externo, quando viável; servidores DNS dedicados; e seguir as orientações técnicas para um DNS tão seguro e resistente quanto possível.",
			Shows:   "O scan vê o que o DNS publica sobre DNSSEC (assinaturas que permitem confirmar que as respostas não foram alteradas), como a cadeia de confiança, os algoritmos e a validade das assinaturas. Não vê se há DNS protetor, não avalia a cifragem do tráfego DNS nem se os servidores são dedicados, e não mostra que a entidade ponderou estas práticas.",
		},
		EN: Plain{
			Meaning: "Non-binding ENISA guidance on Regulation 2024/2690: it suggests considering good practices for DNS security. The list is only a set of examples: DNSSEC; protective DNS and encrypting internal and external DNS traffic, where feasible; dedicated DNS servers; and following technical guidance to make DNS as secure and resilient as possible.",
			Shows:   "The scan sees what the DNS publishes about DNSSEC (signatures that let others confirm answers were not altered), such as the chain of trust, the algorithms and the signature validity dates. It cannot see whether protective DNS is used, does not assess DNS traffic encryption or whether servers are dedicated, and does not show that the entity considered these practices.",
		},
	},
	"ENISA, Technical Implementation Guidance v1.0 (junho de 2025), p. 95 (96 do PDF), orientação indicativa e não vinculativa | standards such as Start transport layer security (STARTTLS), DNS-based authentication of named entities (DANE), domain-based message authentication, reporting and& conformance (DMARC), DomainKeys identified mail (DKIM) and sender policy framework": {
		PT: Plain{
			Meaning: "Orientação não vinculativa da ENISA sobre o Regulamento 2024/2690: no correio eletrónico, sugere considerar normas como STARTTLS, DANE, DMARC, DKIM e SPF («sender policy framework»). O texto «and&» está assim no original. A lista, só exemplificativa, inclui também filtragem de spam e vírus e a verificação de endereços Web nas mensagens.",
			Shows:   "O scan vê sinais externos sobre estas normas: o que o domínio publica e, quando testa os servidores, a proteção da ligação. O excerto não nomeia MTA-STS nem TLS-RPT: relacioná-los com «normas como» é a nossa leitura. O scan não vê a filtragem interna nem a verificação de endereços, e não mostra se a entidade ponderou estas normas.",
		},
		EN: Plain{
			Meaning: "Non-binding ENISA guidance on Regulation 2024/2690: for e-mail, it suggests considering standards such as STARTTLS, DANE, DMARC, DKIM and SPF (sender policy framework). The text «and&» is printed that way in the original. The list, which only gives examples, also includes spam and virus filtering and the checking of web addresses in messages.",
			Shows:   "The scan sees outside signs about these standards: what the domain publishes and, when it tests the servers, how the connection is protected. The passage does not name MTA-STS or TLS-RPT: relating them to «standards such as» is our reading. The scan cannot see internal filtering or address checking, and does not show whether the entity considered these standards.",
		},
	},
	"ENISA, Technical Implementation Guidance v1.0 (junho de 2025), p. 96 (97 do PDF), orientação indicativa e não vinculativa | Consider Border Gateway Protocol (BGP)": {
		PT: Plain{
			Meaning: "Orientação não vinculativa da ENISA: sugere ter em conta o BGP (o protocolo com que as redes anunciam entre si os caminhos na Internet) no encaminhamento. A frase é muito curta; a nota de rodapé remete para um guia da ENISA sobre como reforçar o BGP. A nossa leitura: o que importa é a segurança do BGP, e não apenas usá-lo.",
			Shows:   "O scan consulta fontes públicas sobre que rede anuncia os endereços e sobre o RPKI (registo de que redes podem anunciar cada bloco de endereços). A frase não nomeia o RPKI: essa ligação é nossa. Essa rede pode ser de um fornecedor. O scan não vê a configuração dos routers nem os filtros, e não mostra se a entidade ponderou esta orientação.",
		},
		EN: Plain{
			Meaning: "Non-binding ENISA guidance: it suggests considering BGP (the protocol networks use to announce Internet paths to each other) for routing. The sentence is very short; its footnote points to an ENISA guide on how to strengthen BGP. Our reading: what matters is the security of BGP, not just using it.",
			Shows:   "The scan checks public sources for which network announces the addresses, and for RPKI (a record of which networks may announce each address block). The sentence does not name RPKI: that link is ours. The network may belong to a provider. The scan cannot see router settings or filters, and does not show whether the entity considered this guidance.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Básico, controlo PR.SD-2, medida (p. 71; o nível aplicável depende da matriz de risco da entidade) | A entidade deve implementar mecanismos criptográficos para o acesso aos dados e informação considerada crítica/ sensível": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes; vale no nível Básico e nos superiores. A medida pede mecanismos criptográficos (como a cifragem) para o acesso a dados e informação considerada crítica ou sensível. Não fala de todos os dados: é a entidade que tem de saber quais são os críticos ou sensíveis.",
			Shows:   "O scan não sabe que dados a entidade considera críticos ou sensíveis. Vê só ligações públicas que consegue testar de fora e informação publicada sobre a sua proteção. Não cobre os acessos a esses dados nem a rede interna.",
		},
		EN: Plain{
			Meaning: "For essential and important entities; it applies at the Basic level and above. The measure asks for cryptographic mechanisms (such as encryption) for access to data and information considered critical or sensitive. It does not speak of all data: the entity has to know which data are critical or sensitive.",
			Shows:   "The scan does not know which data the entity considers critical or sensitive. It only sees public connections it can test from outside, and published information about how they are protected. It does not cover access to those data or the internal network.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Básico, controlo PR.SD-2, critério de verificação (p. 71; o nível aplicável depende da matriz de risco da entidade) | Evidência técnica da implementação de mecanismos criptográficos para os dados em trânsito": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes; vale no nível Básico e nos superiores. A frase é o critério de verificação: ter prova técnica de que há mecanismos criptográficos (como a cifragem) nos dados em trânsito. A medida, na mesma linha da tabela, pede esses mecanismos para o acesso a dados e informação considerada crítica ou sensível.",
			Shows:   "O scan só vê ligações públicas que consegue testar de fora e informação publicada sobre a sua proteção; uma regra ou um registo publicado não prova, por si, que os dados vão cifrados. Pode dar evidência parcial. Não vê a rede interna, não sabe que dados a entidade considera críticos ou sensíveis e não cobre todos os acessos a esses dados.",
		},
		EN: Plain{
			Meaning: "For essential and important entities; it applies at the Basic level and the higher ones. The quote is the verification criterion: having technical evidence that cryptographic mechanisms (such as encryption) are in place for data in transit. The measure in the same table row asks for such mechanisms for access to data and information considered critical or sensitive.",
			Shows:   "The scan only sees public connections it can test from outside and published information about their protection; a published rule or record does not by itself prove that data travels encrypted. It can give partial evidence. It cannot see the internal network, does not know which data the entity considers critical or sensitive, and does not cover every access to that data.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Elevado, controlo PR.SD-2, medida (p. 82; o nível aplicável depende da matriz de risco da entidade) | A entidade deve implementar controlos de segurança que garantam a confidencialidade e integridade da informação em trânsito, consoante a sua classificação, para todos os fluxos de dados e interfaces de comunicação para o exterior, de acordo com a Política de Classificação e Gestão de Dados, incluindo quando há recurso a suportes de armazenamento amovíveis": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes no nível Elevado: controlos que protejam a informação em trânsito contra leitura indevida e alteração, consoante a sua classificação, em todos os fluxos e interfaces para o exterior, segundo a Política de Classificação e Gestão de Dados e incluindo o uso de suportes amovíveis. A seguir, a medida exige que as exceções fiquem registadas.",
			Shows:   "O scan vê apenas sinais em alguns pontos públicos: ligações que testa ou informação publicada sobre a sua proteção. Não cobre todos os fluxos e interfaces, não conhece a classificação da informação nem a política, e não vê suportes amovíveis nem o registo de exceções. Uma regra ou um registo publicado não prova, por si, que os dados estão protegidos.",
		},
		EN: Plain{
			Meaning: "For essential and important entities at the High level: controls that protect information in transit against improper reading and alteration, according to its classification, for all outward data flows and interfaces, following the Data Classification and Management Policy and including the use of removable media. The measure goes on to require that exceptions be recorded.",
			Shows:   "The scan only sees signs at some public points: connections it tests, or published information about how they are protected. It does not cover all flows and interfaces, does not know the classification of the information or the policy, and sees neither removable media nor the record of exceptions. A published rule or record does not by itself prove that data are protected.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Básico, controlo GR.CA-7 (p. 69; o nível aplicável depende da matriz de risco da entidade; enquadramento interpretativo) | A entidade deve efetuar avaliações do risco da cadeia de abastecimento pelo menos uma vez por ano ou sempre que relevante": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes; vale no nível Básico e nos superiores. A entidade avalia os riscos da sua cadeia de abastecimento (quem lhe fornece produtos e serviços) pelo menos uma vez por ano, ou sempre que for relevante. O critério de verificação é o registo documentado dessas avaliações.",
			Shows:   "O scan do domínio público de um fornecedor pode, na nossa leitura, dar um dado para essa avaliação, mas não a faz. Não conhece o contrato nem o que o fornecedor presta, e não mostra que a avaliação foi feita, registada ou repetida.",
		},
		EN: Plain{
			Meaning: "For essential and important entities; it applies at the Basic level and above. The entity assesses the risks of its supply chain (those who supply it with products and services) at least once a year, or whenever relevant. The verification criterion is the documented record of those assessments.",
			Shows:   "A scan of a supplier's public domain can, in our reading, give one input to that assessment, but it is not the assessment. It does not know the contract or what the supplier provides, and does not show that the assessment was done, recorded or repeated.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Substancial, controlo GR.CA-7 (p. 75; o nível aplicável depende da matriz de risco da entidade; enquadramento interpretativo) | A entidade deve mitigar os riscos identificados durante o processo de avaliação do risco da cadeia de abastecimento": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes no nível Substancial e no Elevado. Depois de avaliar os riscos da cadeia de abastecimento, a entidade deve reduzir os que identificou. O critério de verificação é o registo das medidas aplicadas.",
			Shows:   "O scan pode apontar pontos fracos visíveis no domínio de um fornecedor, que a entidade pode querer tratar com ele. Não diz quais são os riscos identificados pela entidade nem mostra que foram reduzidos ou registados.",
		},
		EN: Plain{
			Meaning: "For essential and important entities at the Substantial and High levels. After assessing supply chain risks, the entity must reduce the ones it identified. The verification criterion is the record of the measures applied.",
			Shows:   "The scan can point to weaknesses visible on a supplier domain, which the entity may want to raise with it. It does not say which risks the entity identified and does not show that they were reduced or recorded.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Elevado, controlo GR.CA-7 (p. 80; o nível aplicável depende da matriz de risco da entidade; enquadramento interpretativo) | A entidade deve realizar avaliações da cibersegurança dos seus fornecedores em conformidade com o nível de exigência requerido": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes no nível Elevado: avaliar a cibersegurança dos fornecedores de acordo com o nível de exigência requerido. O critério de verificação é o registo dessa avaliação e dá como exemplos certificados válidos do Selo de Maturidade Digital, relatórios de auditorias e resultados de testes de cibersegurança.",
			Shows:   "O scan do domínio público de um fornecedor pode, na nossa leitura, ser um contributo para essa avaliação, mas não a substitui. Não vê a segurança interna do fornecedor, os seus certificados do Selo, auditorias ou outros testes. Não define o nível de exigência e não mostra se a entidade fez e registou a avaliação.",
		},
		EN: Plain{
			Meaning: "For essential and important entities at the High level: assess the cybersecurity of their suppliers according to the level of demand required. The verification criterion is a record of that assessment, and it gives as examples valid Digital Maturity Seal (Selo de Maturidade Digital) certificates, audit reports and results of cybersecurity tests.",
			Shows:   "In our reading, a scan of a supplier's public domain can be one input to that assessment, but it does not replace it. It cannot see the supplier's internal security, Seal certificates, audits or other tests. It does not set the level of demand, and does not show whether the entity carried out and recorded the assessment.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo B, controlo O.PSF (p. 86; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III; enquadramento interpretativo) | A entidade deve inventariar os fornecedores com acesso a sistemas de informação e obter contactos para notificação de incidentes de cibersegurança": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes, no grupo B (o grupo A também o aplica). Inventariar os fornecedores com acesso a sistemas de informação e obter contactos para notificar incidentes de cibersegurança. O critério de verificação é a lista de fornecedores documentada.",
			Shows:   "O scan não diz que fornecedores têm acesso aos sistemas nem recolhe contactos para incidentes. Só observa o domínio que lhe indicam: não faz a lista nem mostra que está completa ou documentada.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities, in group B (group A must meet it too). List the suppliers with access to information systems and get contacts for reporting cybersecurity incidents. The verification criterion is the documented list of suppliers.",
			Shows:   "The scan does not say which suppliers have access to the systems and does not collect incident contacts. It only observes the domain it is given: it does not make the list or show that it is complete or documented.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo A, controlo O.PSF (p. 88; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III; o grupo A aplica também o grupo B; enquadramento interpretativo) | A entidade deve definir e implementar uma Política de Segurança de Fornecedores que determine os mecanismos de avaliação de risco da cadeia de abastecimento e os critérios de aceitação": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes no grupo A. Definir e aplicar uma política de segurança de fornecedores que fixe como se avalia o risco da cadeia de abastecimento e que critérios de aceitação se usam. O critério de verificação é a política aprovada e implementada.",
			Shows:   "Na nossa leitura, um scan do domínio de um fornecedor pode quando muito dar um dado para essa avaliação de risco. Não mostra que a política existe, foi aprovada ou é aplicada, nem define critérios de aceitação.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities in group A. Define and apply a supplier security policy that sets how supply chain risk is assessed and which acceptance criteria are used. The verification criterion is the policy approved and implemented.",
			Shows:   "In our reading, a scan of a supplier's domain can at most give one input to that risk assessment. It does not show that the policy exists, was approved or is applied, and it sets no acceptance criteria.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo B, controlo T.PEW, medida (p. 86; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III; enquadramento interpretativo) | A entidade deve garantir que aplica as melhores práticas a nível de segurança de correio eletrónico e páginas de Internet": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes, no grupo B (o grupo A também a aplica). Medida: garantir que se aplicam as melhores práticas de segurança no correio eletrónico e nas páginas de Internet. Não diz que práticas são. O critério de verificação, noutra coluna, fala em autenticação do correio e em protocolos seguros nas páginas Web.",
			Shows:   "O texto não nomeia STARTTLS, MTA-STS nem DANE, e o critério não fala em cifrar o correio em trânsito. Tratá-los como boas práticas desta medida é a nossa leitura. O scan só vê o que o domínio publica e, com --active, o que testa.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities, in group B (group A applies it too). Measure: make sure that best security practices for e-mail and web pages are applied. It does not say which. The verification criterion, in another column, speaks of e-mail authentication and of secure protocols on web pages.",
			Shows:   "The text does not name STARTTLS, MTA-STS or DANE, and the criterion does not speak of encrypting mail in transit. Treating them as best practices under this measure is our reading. The scan sees only what the domain publishes and, with --active, what it tests.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo A, controlo T.PEW, medida (p. 88; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III; o grupo A aplica também o grupo B; enquadramento interpretativo) | A entidade deve garantir que são aplicadas as melhores práticas a nível de segurança de correio eletrónico e páginas de Internet": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes do grupo A. Medida: garantir que são aplicadas as melhores práticas de segurança no correio eletrónico e nas páginas de Internet. Não diz que práticas são. O critério de verificação, noutra coluna, fala em autenticação e validação do correio e, nas páginas Web, em protocolos seguros, certificados e cabeçalhos.",
			Shows:   "O texto não nomeia STARTTLS, MTA-STS nem DANE, e o critério não fala em cifrar o correio em trânsito. Tratá-los como boas práticas desta medida é a nossa leitura. O scan só vê o que o domínio publica e, com --active, o que testa.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities in group A. Measure: make sure that best security practices for e-mail and web pages are applied. It does not say which. The verification criterion, in another column, speaks of e-mail authentication and validation and, on web pages, of secure protocols, certificates and headers.",
			Shows:   "The text does not name STARTTLS, MTA-STS or DANE, and the criterion does not speak of encrypting mail in transit. Treating them as best practices under this measure is our reading. The scan sees only what the domain publishes and, with --active, what it tests.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo III, nível Elevado, controlo PR.SP-1 (p. 83; o nível aplicável depende da matriz de risco da entidade; enquadramento interpretativo) | A entidade deve configurar os seus sistemas críticos com base no princípio de funcionalidades mínimas e desativar todos os protocolos, portos e serviços desnecessários": {
		PT: Plain{
			Meaning: "Para entidades essenciais e importantes no nível Elevado. Nos sistemas críticos, a entidade deve configurar só as funções mínimas necessárias e desativar todos os protocolos, portos (pontos de entrada na rede) e serviços desnecessários. A medida pede também controlos que bloqueiem tudo por defeito e só permitam exceções.",
			Shows:   "O scan pode ver se um servidor testado ainda aceita versões antigas de TLS ou SSL. A nossa leitura é que são protocolos a desativar, mas o texto não os nomeia. O scan não sabe se o servidor é um sistema crítico nem se a entidade os considera necessários. Não avalia a desativação de tudo o que é desnecessário, nem o bloqueio por defeito.",
		},
		EN: Plain{
			Meaning: "For essential and important entities at the High level. On critical systems, the entity must configure only the minimum functions needed and disable all unnecessary protocols, ports (entry points on the network) and services. The measure also asks for controls that block everything by default and allow only exceptions.",
			Shows:   "The scan can see whether a tested server still accepts old versions of TLS or SSL. Our reading is that these are protocols to disable, but the text does not name them. The scan does not know whether the server is a critical system or whether the entity considers them necessary. It does not assess whether everything unnecessary is disabled, or blocking by default.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo A, controlo T.PEW, critério de verificação (p. 88; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III; o grupo A aplica também o grupo B) | Evidência técnica da implementação de mecanismos de segurança para autenticação e validação do correio eletrónico e utilização de protocolos seguros, certificados digitais e configuração dos cabeçalhos de segurança nas páginas de Internet": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes do grupo A (que aplicam também o grupo B). Critério de verificação: prova técnica de mecanismos para autenticar e validar o correio e do uso, nas páginas Web, de protocolos seguros, certificados digitais e cabeçalhos de segurança (instruções do servidor ao browser). A medida pede as melhores práticas no correio e na Web.",
			Shows:   "O scan vê só uma parte, de fora: o que o domínio publica sobre autenticação do correio e, nos sites que testa, TLS, certificados e cabeçalhos de segurança. Não cobre todos os sistemas e páginas nem vê se o correio recebido é de facto validado. O texto não nomeia normas nem cabeçalhos concretos: ligar cada resultado a ele é a nossa leitura.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities in group A (which must also meet group B). Verification criterion: technical evidence of mechanisms to authenticate and validate e-mail and of the use, on web pages, of secure protocols, digital certificates and security headers (instructions from the server to the browser). The measure asks for best practices in e-mail and web security.",
			Shows:   "The scan sees only part of this, from outside: what the domain publishes about e-mail authentication and, on the sites it tests, TLS, certificates and security headers. It does not cover all systems and pages, or see whether incoming mail is actually validated. The text names no specific standards or headers: linking each result to it is our reading.",
		},
	},
	"Regulamento (CNCS) n.º 756/2026, anexo IV, grupo B, controlo T.PEW, critério de verificação (p. 86; só para entidades públicas relevantes, não para as entidades essenciais e importantes do anexo III) | Evidência técnica da implementação de mecanismos de segurança para autenticação do correio eletrónico e utilização de protocolos seguros e certificados digitais nas páginas de Internet": {
		PT: Plain{
			Meaning: "Só para entidades públicas relevantes, no grupo B (o grupo A também o aplica). Critério de verificação: prova técnica de mecanismos para autenticar o correio (confirmar a origem das mensagens) e do uso de protocolos seguros e certificados digitais nas páginas Web. A medida, na mesma linha da tabela, pede as melhores práticas de segurança no correio e na Web.",
			Shows:   "O scan vê só uma parte, de fora: o que o domínio publica sobre autenticação do correio e, nos sites que testa, TLS e certificados. Não cobre todos os sistemas e páginas, nem mostra que cada mensagem enviada é autenticada. O texto não nomeia normas concretas: ligar cada resultado a ele é a nossa leitura.",
		},
		EN: Plain{
			Meaning: "Only for public relevant entities, in group B (group A applies it too). Verification criterion: technical evidence of mechanisms to authenticate e-mail (confirm where messages come from) and of the use of secure protocols and digital certificates on web pages. The measure in the same table row asks for best practices in e-mail and web security.",
			Shows:   "The scan sees only part of this, from outside: what the domain publishes about e-mail authentication and, on the sites it tests, TLS and certificates. It does not cover all systems and pages, or show that every message sent is authenticated. The text names no specific standards: linking each result to it is our reading.",
		},
	},
	"Regulamento de Execução (UE) 2024/2690, anexo, ponto 6.7.2, al. k) (só para as entidades por ele abrangidas) | Adotam um plano de execução para a implantação de normas modernas, internacionalmente acordadas e interoperáveis em matéria de comunicações por correio eletrónico, de modo a proteger tais comunicações e a atenuar as vulnerabilidades associadas às ameaças relacionadas com o correio eletrónico, e estabelecem medidas para acelerar essa implantação": {
		PT: Plain{
			Meaning: "Só para os prestadores digitais abrangidos por este regulamento (como DNS, nuvem, centros de dados, serviços geridos, plataformas em linha ou serviços de confiança). Têm de adotar um plano para implantar normas modernas de correio, acordadas internacionalmente e interoperáveis, para proteger o correio e atenuar vulnerabilidades ligadas às suas ameaças, e definir medidas para o acelerar.",
			Shows:   "O scan vê sinais externos de algumas normas de correio: o que o domínio publica e, quando testa os servidores, a ligação. A alínea não nomeia normas: ligar cada resultado a ela é a nossa leitura. O scan não vê o plano nem as medidas para acelerar a implantação. Uma norma visível não prova que há plano, e a sua falta não prova que não há.",
		},
		EN: Plain{
			Meaning: "Only for the digital providers covered by this Regulation (such as DNS, cloud, data centre, managed service, online platform or trust service providers). They must adopt a plan to deploy modern, internationally agreed and interoperable e-mail standards, to protect e-mail and reduce weaknesses linked to e-mail threats, and set measures to speed up that deployment.",
			Shows:   "The scan sees outside signs of some e-mail standards: what the domain publishes and, when it tests the servers, the connection. This point names no standards: linking each result to it is our reading. The scan cannot see the plan or the measures to speed up deployment. A visible standard does not prove a plan exists, and a missing one does not prove there is none.",
		},
	},
	"Regulamento de Execução (UE) 2024/2690, anexo, ponto 6.7.2, al. l) (só para as entidades por ele abrangidas) | Aplicam as melhores práticas no que se refere à segurança do DNS, à segurança do encaminhamento na Internet e à higiene do encaminhamento do tráfego com origem e destino na rede": {
		PT: Plain{
			Meaning: "Só para os prestadores digitais abrangidos por este regulamento (como DNS, nuvem, centros de dados, serviços geridos, plataformas em linha ou serviços de confiança). Têm de aplicar as melhores práticas de segurança do DNS e do encaminhamento na Internet e de higiene do encaminhamento do tráfego com origem e destino na rede. Não diz quais são nem que rede é.",
			Shows:   "O scan vê apenas indícios públicos: dados de DNSSEC, que rede anuncia os endereços e informação de RPKI (que redes podem anunciar cada bloco de endereços). A alínea não nomeia DNSSEC, BGP nem RPKI: a ligação é a nossa leitura. A rede pode ser de um fornecedor. O scan não vê filtros de tráfego, a configuração dos routers nem as restantes práticas.",
		},
		EN: Plain{
			Meaning: "Only for the digital providers covered by this Regulation (such as DNS, cloud, data centre, managed service, online platform or trust service providers). They must apply best practices for DNS security, Internet routing security and routing hygiene for traffic from and to the network. It does not say which they are or which network.",
			Shows:   "The scan only sees public clues: DNSSEC data, which network announces the addresses and RPKI information (which networks may announce each address block). This point does not name DNSSEC, BGP or RPKI: the link is our reading. The network may belong to a provider. The scan cannot see traffic filters, router settings or the other practices.",
		},
	},
	"Regulamento de Execução (UE) 2024/2690, anexo, ponto 9.2, al. a) (só para as entidades por ele abrangidas) | Em conformidade com a classificação de ativos das entidades pertinentes, o tipo, a força e a qualidade das medidas criptográficas necessárias para proteger os ativos das referidas entidades, incluindo os dados inativos e os dados em trânsito": {
		PT: Plain{
			Meaning: "Só para os prestadores digitais abrangidos por este regulamento. A sua política e procedimentos de criptografia têm de definir, de acordo com a classificação dos ativos (as categorias que a entidade atribui ao que tem de proteger), que tipo, força e qualidade de medidas criptográficas são necessárias, incluindo para dados guardados e dados em trânsito.",
			Shows:   "O scan vê, nas ligações que testa de fora, escolhas técnicas como versões de TLS, conjuntos de cifras (as combinações de algoritmos) ou a chave e a assinatura do certificado. Não vê a política nem os procedimentos, a classificação dos ativos, os dados guardados ou os sistemas internos, e não sabe que força a entidade definiu como necessária.",
		},
		EN: Plain{
			Meaning: "Only for the digital providers covered by this Regulation. Their cryptography policy and procedures must set out, in line with their asset classification (the categories the entity gives to what it must protect), what type, strength and quality of cryptographic measures are needed, including for stored data and data in transit.",
			Shows:   "On the connections it tests from outside, the scan sees technical choices such as TLS versions, cipher suites (the combinations of algorithms) or the certificate key and signature. It cannot see the policy or procedures, the asset classification, stored data or internal systems, and does not know what strength the entity has set as necessary.",
		},
	},
}
