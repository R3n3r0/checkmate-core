package plugincontract

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Un finding è un'osservazione su un asset che vale la pena ricordare fra una
// scansione e l'altra: una porta aperta, un certificato in scadenza, una CVE,
// un header di sicurezza mancante. I plugin li mettono nell'uscita "findings"
// (Output.Data["findings"], una lista); a fine run l'host li salva, li
// confronta con quelli del run precedente dello stesso workflow e registra
// cosa è comparso, cosa è sparito e cosa è cambiato.
//
// Un plugin non deve per forza produrne: i nodi di trasformazione non ne hanno.

// FindingsPort è il nome dell'uscita in cui l'host cerca i finding.
const FindingsPort = "findings"

// TypeFindings è il tipo della porta FindingsPort.
const TypeFindings = "findings"

// Severity è la gravità di un finding, in ordine crescente.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// severityRank serve a confrontare e ordinare le gravità.
var severityRank = map[Severity]int{
	SeverityInfo: 0, SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4,
}

// Rank ritorna la posizione della gravità (info=0 … critical=4); -1 se non è
// una gravità valida.
func (s Severity) Rank() int {
	if r, ok := severityRank[s]; ok {
		return r
	}
	return -1
}

// Valid dice se s è una delle gravità previste.
func (s Severity) Valid() bool { return s.Rank() >= 0 }

// Finding è il formato comune dei finding.
//
// L'identità di un finding è (Asset, Kind, Key): due run che riportano la
// stessa terna parlano della stessa cosa, e l'host la considera ancora aperta.
// Key va scelta stabile: "tcp/22" per una porta, "CVE-2024-6387" per una CVE,
// "strict-transport-security" per un header. Ciò che cambia da un run all'altro
// (versione rilevata, giorni alla scadenza) va in Title, Detail o Evidence.
type Finding struct {
	// Asset è l'oggetto osservato: IP, hostname o URL. Obbligatorio.
	Asset string `json:"asset"`
	// Kind è la famiglia del finding, in kebab-case: "open-port", "cve",
	// "tls-certificate", "http-header", "dns-mail", "ssh-algorithm"...
	Kind string `json:"kind"`
	// Key distingue i finding dello stesso Kind sullo stesso Asset.
	Key string `json:"key"`
	// Severity è la gravità; vuota vale info.
	Severity Severity `json:"severity,omitempty"`
	// Title è una riga leggibile, es. "OpenSSH 8.2 vulnerabile a CVE-2024-6387".
	Title string `json:"title"`
	// Detail spiega il problema e, se c'è, come correggerlo.
	Detail string `json:"detail,omitempty"`
	// Port e Protocol, se il finding riguarda un servizio.
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	// Evidence sono i dati grezzi a supporto (banner, header, record DNS).
	Evidence map[string]any `json:"evidence,omitempty"`
	// References sono URL di approfondimento (advisory, NVD, documentazione).
	References []string `json:"references,omitempty"`
}

// Fingerprint è l'identità stabile del finding, usata dall'host per
// riconoscerlo nei run successivi.
func (f Finding) Fingerprint() string {
	h := sha256.Sum256([]byte(strings.ToLower(f.Asset) + "\x00" + f.Kind + "\x00" + f.Key))
	return hex.EncodeToString(h[:16])
}

// Normalize applica i default (gravità info) e ritorna false se mancano i
// campi obbligatori (Asset, Kind, Key, Title).
func (f *Finding) Normalize() bool {
	f.Asset = strings.TrimSpace(f.Asset)
	if f.Severity == "" {
		f.Severity = SeverityInfo
	}
	return f.Asset != "" && f.Kind != "" && f.Key != "" && f.Title != "" && f.Severity.Valid()
}

// FindingsData converte i finding nel formato di Output.Data, così che
// arrivino all'host e ai nodi a valle come JSON qualunque.
func FindingsData(fs []Finding) []any {
	out := make([]any, 0, len(fs))
	for _, f := range fs {
		m := map[string]any{
			"asset": f.Asset, "kind": f.Kind, "key": f.Key,
			"severity": string(f.Severity), "title": f.Title,
		}
		if f.Detail != "" {
			m["detail"] = f.Detail
		}
		if f.Port != 0 {
			m["port"] = f.Port
		}
		if f.Protocol != "" {
			m["protocol"] = f.Protocol
		}
		if len(f.Evidence) > 0 {
			m["evidence"] = f.Evidence
		}
		if len(f.References) > 0 {
			refs := make([]any, len(f.References))
			for i, r := range f.References {
				refs[i] = r
			}
			m["references"] = refs
		}
		out = append(out, m)
	}
	return out
}
