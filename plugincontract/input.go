package plugincontract

import "encoding/json"

// Input è ciò che l'host passa a Execute.
type Input struct {
	// Config è l'istanza di configurazione del nodo, conforme a ConfigSchema.
	Config json.RawMessage `json:"config,omitempty"`
	// Data sono gli output dei nodi a monte nel flow, indicizzati per nome porta.
	Data map[string]any `json:"data,omitempty"`

	// State è lo stato persistente del nodo (vedi Manifest.State): il JSON
	// che il plugin ha restituito in Output.State l'ultima volta che questo
	// nodo di questo workflow è riuscito. Vuoto alla prima esecuzione, dopo
	// un azzeramento dalla console, fuori da un workflow
	// (POST /api/plugins/execute) e per i plugin che non lo dichiarano.
	State json.RawMessage `json:"state,omitempty"`

	// AssetMeta sono i metadati degli host scritti dall'operatore (pagina
	// Asset), per i plugin che dichiarano ContextAssetMeta in
	// Manifest.Context. La chiave è l'host come lo calcola HostOf; ci sono
	// solo gli host che compaiono negli ingressi del nodo e che hanno
	// metadati, al massimo MaxAssetMetaHosts. In sola lettura: per scriverli
	// c'è il nodo asset-meta-sync@builtin. Per cercare un asset usare
	// MetaOf, che applica HostOf.
	AssetMeta map[string]AssetMeta `json:"asset_meta,omitempty"`

	// Proxy e' la URL del proxy netguard di questa esecuzione
	// (http://utente:token@127.0.0.1:porta), valorizzata dall'host solo per i
	// plugin con Manifest.NetguardProxy. Contiene una credenziale valida
	// finche' dura l'esecuzione: non va scritta in log, risultati o errori.
	Proxy string `json:"proxy,omitempty"`

	// NetScope sono gli ambiti autorizzati di questa esecuzione, che
	// l'host passa quando il team del workflow (o di chi lancia un
	// workflow comune) ha il controllo dei bersagli in "registra" o
	// "applica" e il plugin è net:private. L'SDK (plugincontract/serve) li
	// dà a plugins/netguard per la durata della chiamata: ogni connessione
	// aperta con netguard (Dialer, Transport, Client, i redirect) verso un
	// host fuori si rifiuta in "applica" e si scrive nel log in
	// "registra". nil, nessun ambito: tutto come prima. Lo valorizza solo
	// l'host.
	NetScope *NetScope `json:"net_scope,omitempty"`
}

// NetScope sono gli ambiti autorizzati di un'esecuzione (Input.NetScope).
type NetScope struct {
	// Mode è NetScopeApplica o NetScopeRegistra. Un altro valore vale
	// NetScopeApplica.
	Mode string `json:"mode"`
	// Targets sono le voci delle regole consenti del team: nomi esatti,
	// *.dominio (i sottodomini, non il dominio), indirizzi e reti CIDR,
	// già normalizzati. Vuota in "applica": nessun host è ammesso.
	Targets []string `json:"targets"`
}

// Modalità di NetScope: le stesse del controllo dei bersagli della policy.
const (
	NetScopeApplica  = "applica"
	NetScopeRegistra = "registra"
)

// AssetMeta sono i metadati di un host che l'host passa ai plugin.
type AssetMeta struct {
	Owner string   `json:"owner,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	// Criticality è low, medium, high, critical o vuota (non assegnata).
	Criticality string `json:"criticality,omitempty"`
}

// MetaOf ritorna i metadati dell'host di asset (un IP, un nome, una URL,
// host:porta), se l'host li ha passati.
func (in Input) MetaOf(asset string) (AssetMeta, bool) {
	if len(in.AssetMeta) == 0 {
		return AssetMeta{}, false
	}
	h := HostOf(asset)
	if h == "" {
		return AssetMeta{}, false
	}
	m, ok := in.AssetMeta[h]
	return m, ok
}
