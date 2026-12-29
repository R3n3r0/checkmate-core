package pluginhost

import "go-va-continous-scanner/plugincontract"

// Entry è un plugin caricato nel registry, con il suo runtime e manifest.
type Entry struct {
	// ID identifica univocamente l'istanza caricata: "<nome>@<runtime>".
	// Lo stesso plugin può quindi essere caricato sia come .so che come
	// subprocess e coesistere nel registry.
	ID       string                  `json:"id"`
	Name     string                  `json:"name"`
	Runtime  Runtime                 `json:"runtime"`
	Manifest plugincontract.Manifest `json:"manifest"`
	runner   Runner
	// SenzaAmbiti dice che il plugin non applica gli ambiti autorizzati
	// dell'esecuzione (Input.NetScope): un .so (gira nel processo
	// dell'host), un subprocess il cui SDK non li conosce, o un plugin che
	// chiede il proxy netguard quando l'operatore l'ha spento
	// (senzaProxyNetguard). Con un team in
	// "applica" la policy lo nega (policy.Richiesta.SenzaAmbiti) e Execute
	// non lo esegue. Non va nel JSON del registry.
	SenzaAmbiti bool `json:"-"`
	// Binario è il binario installato e le capability concesse
	// (RegisterBinario); vuoto per i plugin che non passano
	// dall'installazione (i nodi integrati, i caricati dal disco all'avvio,
	// i finti dei test). Non va nel JSON del registry.
	Binario Binario `json:"-"`
}

// Binario è ciò che services/plugins sa del binario di un plugin installato:
// lo sha256 del file (model.InstalledPlugin.Checksum) e le capability Linux
// concesse con cui gira. Un'approvazione chiesta dalla policy lo lega a sé
// (services/flow, improntaPolicy): un binario reinstallato con la stessa
// versione, o una capability concessa durante l'attesa, chiede di nuovo.
type Binario struct {
	Checksum     string
	Capabilities []string
	// NetnsMode è la concessione per-plugin della modalità di rete via netns
	// (netns.go): "" automatico, "proxy" o "ambito". Come le capability è
	// legata al checksum del binario. Serve a RisolviNetnsMode come override;
	// la decisione la prende chi costruisce i Limits (services/plugins). Vuoto
	// per i plugin che non passano dall'installazione.
	NetnsMode string
}
