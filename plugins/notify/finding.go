package main

// Notifica dei finding. Lo scanner produce gia' finding con una gravita':
// per avvisare non serve passare da alert, basta collegare la sua uscita
// findings alla porta findings di notify e scegliere min_severity.
//
// notify NON emette un'uscita "findings": l'host attribuisce i finding al nodo
// che li emette, e un nodo di consegna che li ripetesse ne diventerebbe
// "proprietario" e potrebbe risolverli quando non li riceve.

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

const (
	maxVociDefault = 20
	maxVociMassimo = 200

	// Tetti ai campi non fidati nel messaggio: una riga per finding deve
	// restare una riga, anche se il titolo arriva da un banner di 4 KiB.
	maxTitoloVoce   = 200
	maxAssetVoce    = 120
	maxDettaglioWeb = 1000

	// maxTesto e' il tetto del testo di Slack ed email. Slack tronca oltre
	// ~40000 caratteri: meglio fermarsi prima e dire quanti ne mancano.
	maxTesto = 30000

	// motivoNessuno e' il motivo riportato quando only_if_any zittisce il nodo.
	motivoNessuno = "nessun finding sopra la soglia"
)

// ordineGravita e' l'ordine di presentazione, dalla piu' grave.
var ordineGravita = []plugincontract.Severity{
	plugincontract.SeverityCritical, plugincontract.SeverityHigh, plugincontract.SeverityMedium,
	plugincontract.SeverityLow, plugincontract.SeverityInfo,
}

// rapporto e' il riassunto dei finding da notificare, uguale per tutti i
// canali: cambia solo come lo si scrive.
type rapporto struct {
	Soglia   plugincontract.Severity
	Voci     []consegna.Voce // gia' ordinate, gia' tagliate a max_items
	Totale   int             // finding sopra la soglia
	Asset    int             // asset distinti fra quelli sopra la soglia
	Conteggi map[plugincontract.Severity]int
	Sotto    int // sotto la soglia
	Omessi   int // sopra la soglia ma oltre max_items
	Scartati int // non validi in ingresso
	Contesto *allarme
	Sommario string
	PiuGrave plugincontract.Severity
	// Risolti sono, fra i Totale, i finding con event resolved (da
	// finding-events): il messaggio li annuncia come chiusi.
	Risolti int
}

// soloRisolti dice se il messaggio parla solo di finding chiusi: titolo,
// oggetto e colore cambiano, non e' un allarme.
func (r rapporto) soloRisolti() bool { return r.Totale > 0 && r.Risolti == r.Totale }

// impostazioniFinding legge e valida la parte di config che riguarda i finding.
func impostazioniFinding(cfg config) (plugincontract.Severity, int, bool, error) {
	soglia, err := consegna.Soglia(cfg.SogliaMinima, plugincontract.SeverityInfo)
	if err != nil {
		return "", 0, false, err
	}
	max := cfg.MaxVoci
	if max == 0 {
		max = maxVociDefault
	}
	if max < 1 || max > maxVociMassimo {
		return "", 0, false, fmt.Errorf("max_items %d fuori scala (1-%d)", cfg.MaxVoci, maxVociMassimo)
	}
	soloSeCe := true
	if cfg.SoloSeCe != nil {
		soloSeCe = *cfg.SoloSeCe
	}
	return soglia, max, soloSeCe, nil
}

// costruisciRapporto decodifica i finding (lista, lista di liste di collect,
// finding singolo, esito di un nodo con un campo findings), applica la soglia
// e il tetto. Con risoltiSempre i finding risolti passano anche sotto la
// soglia: e' il caso di PagerDuty, dove un resolve senza incidente aperto
// non fa nulla, ma un resolve mancato lascia aperto l'incidente di un
// finding la cui gravita' e' scesa prima della correzione.
func costruisciRapporto(grezzo any, soglia plugincontract.Severity, max int, risoltiSempre bool) (rapporto, error) {
	in, err := consegna.Decodifica(grezzo)
	if err != nil {
		return rapporto{}, err
	}
	var tenute []consegna.Voce
	sotto := 0
	for _, v := range in.Voci {
		if v.Severity.Rank() >= soglia.Rank() || (risoltiSempre && v.Risolta()) {
			tenute = append(tenute, v)
		} else {
			sotto++
		}
	}
	r := rapporto{
		Soglia:   soglia,
		Totale:   len(tenute),
		Sotto:    sotto,
		Scartati: in.Scartati,
		Conteggi: map[plugincontract.Severity]int{},
		PiuGrave: plugincontract.SeverityInfo,
	}
	asset := map[string]bool{}
	for _, v := range tenute {
		r.Conteggi[v.Severity]++
		if v.Risolta() {
			r.Risolti++
		}
		asset[strings.ToLower(v.Asset)] = true
		if v.Severity.Rank() > r.PiuGrave.Rank() {
			r.PiuGrave = v.Severity
		}
	}
	r.Asset = len(asset)
	if len(tenute) > max {
		r.Omessi = len(tenute) - max
		tenute = tenute[:max]
	}
	r.Voci = tenute
	r.Sommario = sommarioFinding(r)
	return r, nil
}

// sommarioFinding: "checkmate: 5 finding (2 critical, 3 high) su 2 asset".
// Con soli finding risolti: "checkmate: 2 finding risolti (...) su 1
// asset"; con una parte risolta: "..., di cui 2 risolti".
func sommarioFinding(r rapporto) string {
	var parti []string
	for _, g := range ordineGravita {
		if n := r.Conteggi[g]; n > 0 {
			parti = append(parti, fmt.Sprintf("%d %s", n, g))
		}
	}
	s := fmt.Sprintf("checkmate: %d finding", r.Totale)
	if r.soloRisolti() {
		s += " risolti"
	}
	if len(parti) > 0 {
		s += " (" + strings.Join(parti, ", ") + ")"
	}
	s += fmt.Sprintf(" su %d asset", r.Asset)
	if r.Risolti > 0 && !r.soloRisolti() {
		s += fmt.Sprintf(", di cui %d risolti", r.Risolti)
	}
	return s
}

// etichettaRisolto precede la riga di un finding risolto, in testo.
const etichettaRisolto = "RISOLTO"

// gravitaRiga e' cio' che la riga mostra al posto della gravita': per un
// finding risolto "RISOLTO (critical)", per gli altri la gravita'.
func gravitaRiga(v consegna.Voce) string {
	if v.Risolta() {
		return etichettaRisolto + " (" + string(v.Severity) + ")"
	}
	return strings.ToUpper(string(v.Severity))
}

// dovePorta: "10.0.0.1 (23/tcp)" o solo l'asset.
func dovePorta(v consegna.Voce, asset string) string {
	if v.Port <= 0 {
		return asset
	}
	p := fmt.Sprint(v.Port)
	if v.Protocol != "" {
		p += "/" + v.Protocol
	}
	return asset + " (" + p + ")"
}

// notePiede sono le note in fondo al messaggio: soglia e cio' che non c'e'.
func notePiede(r rapporto) string {
	note := []string{"soglia: " + string(r.Soglia)}
	if r.Sotto > 0 {
		note = append(note, fmt.Sprintf("%d sotto soglia", r.Sotto))
	}
	if r.Scartati > 0 {
		note = append(note, fmt.Sprintf("%d non validi scartati", r.Scartati))
	}
	return strings.Join(note, " · ")
}
