package plugincontract

import "encoding/json"

// Questo file definisce il protocollo di trasporto usato quando un plugin gira
// come processo isolato: JSON su stdio, una richiesta/risposta per riga.
//
// È deliberatamente minimale e indipendente da gRPC: host e plugin si scambiano
// WireRequest/WireResponse. Domani si può sostituire lo stdio con gRPC senza
// toccare né i plugin né l'host, perché il contratto logico resta Plugin.

// Handshake è la prima riga che il plugin scrive su stdout all'avvio, prima di
// qualsiasi richiesta. Serve all'host per verificare di parlare davvero con un
// plugin compatibile e per sincronizzarsi ignorando eventuale rumore iniziale.
type Handshake struct {
	Magic      string `json:"magic"`
	APIVersion int    `json:"api_version"`
	// NetScope dice che il plugin applica Input.NetScope (lo fa l'SDK,
	// plugincontract/serve). Un plugin che non lo dice non riceve gli
	// ambiti: con un team in "applica" l'host non lo esegue.
	NetScope bool `json:"net_scope,omitempty"`
}

// HandshakeMagic identifica in modo univoco il nostro protocollo.
const HandshakeMagic = "go-va-plugin/v1"

// Metodi supportati dal protocollo stdio.
const (
	MethodManifest = "manifest"
	MethodExecute  = "execute"
)

// WireRequest è una richiesta host -> plugin.
type WireRequest struct {
	Method string `json:"method"`
	Input  *Input `json:"input,omitempty"`
}

// WireResponse è una risposta plugin -> host. OK discrimina successo/errore;
// Manifest e Output sono valorizzati in base al metodo invocato.
type WireResponse struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
	Manifest *Manifest       `json:"manifest,omitempty"`
	Output   *Output         `json:"output,omitempty"`
	Raw      json.RawMessage `json:"-"`
}
