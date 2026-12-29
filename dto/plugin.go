package dto

import "encoding/json"

// PluginExecuteRequest è il corpo della richiesta per eseguire un plugin.
type PluginExecuteRequest struct {
	// ID identifica l'istanza caricata: "<nome>@<runtime>" (es. "hello-scan@subprocess").
	ID string `json:"id" binding:"required"`
	// Config è la configurazione del nodo, conforme al ConfigSchema del manifest.
	Config json.RawMessage `json:"config,omitempty"`
	// Data sono gli output dei nodi a monte (input del flow).
	Data map[string]any `json:"data,omitempty"`
	// TimeoutMs limita la durata dell'esecuzione (default lato controller).
	TimeoutMs int `json:"timeout_ms,omitempty"`
}

// PluginRepoInstallRequest installa un plugin compilandolo da un repository.
// Il plugin risultante è sempre untrusted e gira come subprocess: nasce da
// codice di terze parti compilato al momento, quindi non c'è firma da
// verificare e non può essere caricato in-process.
type PluginRepoInstallRequest struct {
	RepoURL string `json:"repo_url" binding:"required"`
	// Indicare esattamente uno fra Tag e Branch.
	Tag    string `json:"tag,omitempty"`
	Branch string `json:"branch,omitempty"`
	// SubPath è il package da compilare dentro il repository (vuoto = radice).
	SubPath string `json:"sub_path,omitempty"`
	// RootFS nomina la directory, sotto PLUGIN_DEPS_DIR, che l'operatore ha
	// preparato con le dipendenze di sistema del plugin. Il plugin viene
	// eseguito in chroot lì dentro: le dipendenze non toccano l'host.
	RootFS string `json:"rootfs,omitempty"`
}
