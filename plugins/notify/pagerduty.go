package main

// PagerDuty, Events API v2. Ogni finding diventa un evento "trigger" con
// dedup_key uguale all'impronta: PagerDuty raggruppa nello stesso alert gli
// eventi con la stessa chiave, quindi un run successivo che ritrova il
// finding non apre un secondo incidente finche' il primo e' aperto. Per
// l'allarme della porta alert la chiave e' l'impronta dell'allarme o, se
// manca, un hash di titolo e sommario.
//
// Un finding con event "resolved" (dalla porta resolved o events di
// finding-events@builtin) diventa invece un evento "resolve" con la stessa
// dedup_key, l'impronta, e chiude l'incidente aperto dal trigger. L'impronta
// e' calcolata qui da asset, kind e key in entrambi i casi, e finding-events
// emette asset, kind e key come lo storico li ha salvati: trigger e resolve
// coincidono. Il nodo resta senza stato: non chiude mai un incidente perche'
// un finding non arriva piu' in ingresso. L'assenza non dice che sia
// risolto (puo' essere sotto soglia, oltre max_items, o il controllo puo'
// non essere avvenuto); lo dice solo lo storico, attraverso finding-events.
//
// La routing key arriva da una variabile d'ambiente (routing_key_env), si
// toglie da ogni errore e non compare nelle uscite. La url, se c'e', deve
// essere https su un host di pagerduty.com: chi scrive il workflow non deve
// poter mandare la routing key a un server suo.

import (
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

// urlPagerDuty e' l'endpoint di default; url lo sostituisce, per esempio per
// la regione EU (https://events.eu.pagerduty.com/v2/enqueue).
const urlPagerDuty = "https://events.pagerduty.com/v2/enqueue"

// dominioPD e' il dominio a cui deve appartenere l'host di url: oggi
// events.pagerduty.com ed events.eu.pagerduty.com.
const dominioPD = "pagerduty.com"

// endpointProvaPD, se valorizzato, sostituisce l'endpoint gia' validato.
// Solo per i test, che parlano con un server locale in http: la config non
// puo' impostarlo.
var endpointProvaPD string

// Azioni dell'Events API v2.
const (
	azioneTriggerPD = "trigger"
	azioneResolvePD = "resolve"
)

// Tetti dei campi dell'evento: PagerDuty tronca summary a 1024 caratteri e
// rifiuta i payload oltre 512 KB.
const (
	maxSommarioPD   = 1024
	maxSorgentePD   = 255
	maxDettagliPD   = 16 << 10
	maxLinkPD       = 5
	maxRispostaPD   = 64 << 10
	tentativiPD     = 3
	maxDedupKeyPD   = 255
	sorgenteDefault = "checkmate"
)

// chiaveRouting riconosce la forma di una integration key: lettere e cifre.
// Serve a fermare una variabile che contiene altro (una URL, un JSON).
var chiaveRouting = regexp.MustCompile(`^[A-Za-z0-9]{20,64}$`)

// eventoPD e' un evento dell'Events API v2, senza la routing key (che si
// aggiunge solo al momento dell'invio). Un resolve ha solo la dedup_key:
// PagerDuty non vuole payload.
type eventoPD struct {
	Azione   string     `json:"-"`
	DedupKey string     `json:"dedup_key"`
	Payload  *payloadPD `json:"payload,omitempty"`
	Links    []linkPD   `json:"links,omitempty"`
}

type payloadPD struct {
	Summary   string         `json:"summary"`
	Source    string         `json:"source"`
	Severity  string         `json:"severity"`
	Component string         `json:"component,omitempty"`
	Group     string         `json:"group,omitempty"`
	Class     string         `json:"class,omitempty"`
	Details   map[string]any `json:"custom_details,omitempty"`
}

type linkPD struct {
	Href string `json:"href"`
	Text string `json:"text,omitempty"`
}

// gravitaPD traduce le gravita' di checkmate nelle quattro di PagerDuty.
// info e low diventano entrambe info: PagerDuty non ha un livello in mezzo.
func gravitaPD(g string) string {
	switch plugincontract.Severity(strings.ToLower(strings.TrimSpace(g))) {
	case plugincontract.SeverityCritical:
		return "critical"
	case plugincontract.SeverityHigh:
		return "error"
	case plugincontract.SeverityMedium:
		return "warning"
	}
	return "info"
}

// eventiDaRapporto: un evento per finding (gia' ordinati e tagliati a
// max_items). L'allarme di contesto, se c'e', va nei dettagli di ognuno. Un
// finding risolto chiude l'incidente: resolve con la stessa dedup_key del
// trigger, l'impronta.
func eventiDaRapporto(r rapporto) []eventoPD {
	out := make([]eventoPD, 0, len(r.Voci))
	for _, v := range r.Voci {
		if v.Risolta() {
			out = append(out, eventoPD{Azione: azioneResolvePD, DedupKey: v.Impronta})
			continue
		}
		asset := consegna.Tronca(consegna.Pulisci(v.Asset), maxAssetVoce)
		titolo := consegna.Tronca(consegna.Pulisci(v.Title), maxTitoloVoce)
		dettagli := map[string]any{
			"fingerprint": v.Impronta,
			"asset":       v.Asset,
			"kind":        v.Kind,
			"key":         v.Key,
			"severity":    string(v.Severity),
			"title":       v.Title,
		}
		if v.Port > 0 {
			dettagli["port"] = v.Port
		}
		if v.Protocol != "" {
			dettagli["protocol"] = v.Protocol
		}
		if d := consegna.Tronca(consegna.PulisciMultiriga(v.Detail), maxDettaglioWeb); d != "" {
			dettagli["detail"] = d
		}
		if v.Evento != "" {
			dettagli["event"] = v.Evento
		}
		if v.Owner != "" {
			dettagli["owner"] = v.Owner
		}
		if v.Criticality != "" {
			dettagli["criticality"] = v.Criticality
		}
		if r.Contesto != nil {
			dettagli["alert"] = map[string]any{"title": r.Contesto.Titolo, "summary": r.Contesto.Sommario}
		}
		var link []linkPD
		for _, rif := range v.References {
			if len(link) >= maxLinkPD {
				break
			}
			if consegna.LinkSicuro(rif) {
				link = append(link, linkPD{Href: rif})
			}
		}
		out = append(out, eventoPD{
			Azione:   azioneTriggerPD,
			DedupKey: v.Impronta,
			Payload: &payloadPD{
				Summary:   consegna.Tronca(fmt.Sprintf("[%s] %s — %s", strings.ToUpper(string(v.Severity)), titolo, dovePorta(v, asset)), maxSommarioPD),
				Source:    consegna.Tronca(asset, maxSorgentePD),
				Severity:  gravitaPD(string(v.Severity)),
				Component: consegna.Tronca(consegna.Pulisci(v.Key), maxSorgentePD),
				Group:     consegna.Tronca(asset, maxSorgentePD),
				Class:     consegna.Tronca(consegna.Pulisci(v.Kind), maxSorgentePD),
				Details:   dettagli,
			},
			Links: link,
		})
	}
	return out
}
