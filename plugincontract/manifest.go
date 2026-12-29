package plugincontract

import "encoding/json"

// Manifest è la descrizione completa del plugin. Un solo manifest serve tre
// scopi: disegnare il nodo nel diagramma (Inputs/Outputs), generare il form di
// config (ConfigSchema, in JSON Schema) e renderizzare i risultati (UI).
type Manifest struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	APIVersion  int      `json:"api_version"`
	Category    Category `json:"category"`
	Description string   `json:"description,omitempty"`

	// ConfigSchema è un JSON Schema: la GUI genera il form di configurazione
	// del nodo a partire da qui.
	ConfigSchema json.RawMessage `json:"config_schema,omitempty"`

	Inputs  []Port   `json:"inputs,omitempty"`
	Outputs []Port   `json:"outputs,omitempty"`
	UI      ResultUI `json:"ui"`

	// Requires elenca i comandi di sistema di cui il plugin ha bisogno per
	// funzionare (es. "nmap", "nikto"). È una DICHIARAZIONE, non un permesso di
	// installare: l'host non installa nulla per conto del plugin. Deve essere
	// l'operatore a preparare il rootfs del plugin con quei binari, e l'host
	// verifica che ci siano prima di considerare il plugin caricabile.
	//
	// Un plugin che dichiara Requires viene eseguito solo dentro il proprio
	// rootfs isolato: è lì che i comandi devono trovarsi, non sull'host.
	Requires []string `json:"requires,omitempty"`

	// Capabilities elenca le capability Linux di cui il plugin ha bisogno
	// (es. "CAP_NET_RAW" per un socket raw, "CAP_NET_BIND_SERVICE" per
	// ascoltare su una porta sotto la 1024). Come Requires è una
	// DICHIARAZIONE: il plugin le riceve solo se l'amministratore gliele
	// concede dopo l'installazione, solo se sono fra quelle che l'host
	// concede (pluginhost.CapabilitaConcedibili) e solo dentro il suo rootfs.
	// Senza concessione il plugin gira come tutti gli altri, senza
	// capability, e deve funzionare in modo ridotto o spiegare cosa manca.
	Capabilities []string `json:"capabilities,omitempty"`

	// Collects dichiara che il nodo AGGREGA le iterazioni. Gli altri nodi a
	// valle di un iteratore girano una volta per elemento; un nodo con
	// Collects gira invece UNA VOLTA SOLA, alla fine, e riceve su ogni porta la
	// lista dei valori arrivati a ciascun giro.
	//
	// È ciò che permette di esprimere "scansiona cinquanta host, POI mandami un
	// report unico": senza, ogni elemento arriverebbe in fondo per conto suo.
	// Come per Items, non è qualcosa che un plugin possa decidere da sé — è
	// l'engine a chiudere il ciclo.
	Collects bool `json:"collects,omitempty"`

	// NetguardProxy chiede all'host un proxy netguard per ogni esecuzione: un
	// proxy HTTP locale (CONNECT e forward) che applica le regole di
	// plugins/netguard a ogni connessione, e la cui URL arriva in
	// Input.Proxy. Serve ai plugin che lanciano strumenti esterni che fanno
	// rete da soli (trivy, nuclei): il plugin passa la URL allo strumento con
	// HTTP_PROXY e HTTPS_PROXY. Il proxy si chiude a fine esecuzione.
	NetguardProxy bool `json:"netguard_proxy,omitempty"`

	// RawNetwork dichiara che il plugin fa rete anche fuori da netguard:
	// socket raw, pacchetti costruiti a mano, strumenti esterni lanciati
	// senza il proxy netguard (nmap). Gli ambiti autorizzati che l'host
	// passa all'esecuzione (Input.NetScope) non valgono per quelle
	// connessioni: con un team in modalità "applica" il nodo parte solo se
	// il controllo preventivo dei bersagli è pulito (nessun bersaglio fuori
	// dagli ambiti, nessun valore ambiguo, raccolta completa), altrimenti
	// la policy lo nega con la regola "bersagli:fuori-da-netguard". Chi non
	// lo dichiara e fa rete fuori da netguard esce dagli ambiti senza che
	// l'host lo sappia.
	RawNetwork bool `json:"raw_network,omitempty"`

	// Examples sono esempi d'uso mostrati nella console, nel dettaglio del
	// plugin: ognuno con una config pronta da applicare al nodo. Facoltativi.
	Examples []Example `json:"examples,omitempty"`
	// Details è una descrizione estesa in Markdown (senza HTML), per i plugin
	// di terzi: per quelli inclusi la console mostra la scheda in docs/plugins.
	// Facoltativa; l'host la tronca oltre MaxDetailsBytes.
	Details string `json:"details,omitempty"`

	// State dichiara che il plugin usa lo stato persistente del nodo: a ogni
	// esecuzione in un workflow l'host gli passa in Input.State ciò che il
	// plugin ha restituito in Output.State l'ultima volta che quel nodo è
	// riuscito, e salva il nuovo Output.State. È ciò che serve a un cursore
	// (l'ultimo certificato visto), a una cache con scadenza o a un conteggio
	// fra un run e l'altro, senza affidarsi a /tmp, che è condiviso e non
	// fidato. Senza la dichiarazione l'host non passa nulla, e un
	// Output.State restituito fa fallire il nodo: lo stato è una scelta del
	// plugin, non un effetto collaterale. Vedi MaxStateBytes.
	State bool `json:"state,omitempty"`

	// Context elenca i contesti in sola lettura che il plugin chiede
	// all'host, oltre ai dati delle porte. Oggi c'è solo ContextAssetMeta.
	// Un valore che l'host non conosce viene ignorato: un plugin scritto per
	// un host più nuovo gira lo stesso, senza quel contesto.
	Context []string `json:"context,omitempty"`

	// Effects dichiara cosa fa il plugin fuori dal suo processo: a quali
	// reti si collega, se può disturbare il bersaglio, se legge i dati di
	// altri workflow, se scrive su sistemi esterni, se legge segreti (vedi
	// le costanti Effect*). L'host lo usa per le regole di policy e per
	// decidere chi può lanciare il nodo. È una DICHIARAZIONE, non un
	// permesso: un plugin che fa più di quanto dichiara lo fermano netguard
	// e il sandbox, non questo campo. Senza Effects il plugin si tratta in
	// modo prudente (vedi HasEffect). L'host scarta i valori che non
	// conosce.
	Effects []Effect `json:"effects,omitempty"`
}

// Contesti che un plugin può chiedere con Manifest.Context.
const (
	// ContextAssetMeta chiede i metadati degli host (proprietario, tag,
	// criticità) che l'operatore ha scritto nella pagina Asset: arrivano in
	// Input.AssetMeta.
	ContextAssetMeta = "asset_meta"
)

// MaxStateBytes è la dimensione massima di Output.State serializzato. Oltre,
// l'host non lo salva e il nodo fallisce: uno stato troncato in silenzio
// sarebbe peggio di nessuno stato.
const MaxStateBytes = 256 << 10

// MaxAssetMetaHosts è il numero massimo di host di cui l'host passa i
// metadati in Input.AssetMeta.
const MaxAssetMetaHosts = 5000

// WantsContext dice se il manifest chiede il contesto c.
func (m Manifest) WantsContext(c string) bool {
	for _, v := range m.Context {
		if v == c {
			return true
		}
	}
	return false
}
