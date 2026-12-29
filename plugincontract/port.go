package plugincontract

// TypeAny è il tipo di porta jolly: una porta di tipo "any" è compatibile con
// qualunque altro tipo. Serve ai nodi generici (es. il router LLM) che accettano
// o instradano dati eterogenei.
const TypeAny = "any"

// TypeUnscoped è il tipo delle porte che portano bersagli NON ancora filtrati
// dallo scope: gli host che una ricerca a pagamento su Shodan o Censys trova
// per una query (internet-search-discovery) possono essere di chiunque. Fa
// eccezione al jolly: una porta "unscoped" si collega solo a un'altra porta
// "unscoped", mai a una "any", così che quei bersagli non arrivino a uno
// scanner attivo senza passare dallo scope (surface-scope, ingresso search).
const TypeUnscoped = "unscoped"

// PortTypesCompatible dice se un'uscita di tipo outType può alimentare un
// ingresso di tipo inType: tipi uguali, oppure uno dei due "any", tranne
// quando uno dei due è "unscoped" (vedi TypeUnscoped). È la regola che l'host
// applica agli edge alla creazione del workflow.
func PortTypesCompatible(outType, inType string) bool {
	if outType == TypeUnscoped || inType == TypeUnscoped {
		return outType == inType
	}
	return outType == inType || outType == TypeAny || inType == TypeAny
}

// Port è una porta di ingresso o uscita del nodo nel diagramma tipo n8n.
// Il Type è un'etichetta logica (es. "host", "portlist", "report") usata per
// validare gli edge tra nodi e per disegnare il nodo nel canvas.
type Port struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	// Required, su una porta di ingresso, dichiara che il nodo non può
	// funzionare senza quel dato: deve arrivargli da un nodo a monte. Un
	// workflow che lascia scollegata una porta obbligatoria viene rifiutato
	// alla creazione, invece di fallire a metà esecuzione. Non ha significato
	// sulle porte di uscita.
	Required bool `json:"required,omitempty"`
	// RequiresApproval, su una porta di ingresso, dichiara che il dato può
	// arrivare solo dall'uscita "approved" di approval-gate@builtin: è ciò
	// che fa partire un'azione con effetti (una pull request, una modifica)
	// soltanto dopo che una persona l'ha approvata. Lo garantisce l'host,
	// non il plugin: un workflow che collega la porta a un altro nodo viene
	// rifiutato alla creazione, e l'host rifiuta di eseguire il plugin con
	// un valore su quella porta che non sia passato dal gate (anche da POST
	// /api/plugins/execute o da un agente). Sulle uscite non ha effetto.
	RequiresApproval bool `json:"requires_approval,omitempty"`
	// Discovery, su una porta di uscita, dichiara che porta host trovati dal
	// plugin (sottodomini, host nello scope, CI di un CMDB): a fine run
	// l'host li aggiunge agli asset come "discovered", da confermare, come
	// gli host dei finding. Vale una lista o un valore singolo di stringhe,
	// o di oggetti con host, hostname, fqdn, ip, address, name o value.
	// Sugli ingressi non ha effetto.
	Discovery bool `json:"discovery,omitempty"`
}

// ResultUI dice alla GUI come renderizzare i risultati del plugin in modo
// dichiarativo, senza che il plugin spedisca codice eseguibile nel browser.
type ResultUI struct {
	// Type: table | graph | gallery | severity | text | json
	Type string `json:"type"`
	// Columns è usato quando Type == "table".
	Columns []string `json:"columns,omitempty"`
}
