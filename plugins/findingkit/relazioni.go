package findingkit

// Le relazioni sono la porta convenzionale "relations": archi fra entità
// (asset, servizi, workload, identità) e finding, che i plugin di inventario
// (k8s-audit, cspm-check) esportano e i nodi di analisi (exposure-graph)
// consumano per ricostruire i percorsi d'attacco. Lo schema è in
// docs/plugin-dev/03-findings.md, sezione "Relazioni".
//
// Ogni capo è un'impronta di 32 cifre esadecimali: quella di un finding
// (plugincontract.Finding.Fingerprint) o quella di un'entità (ImprontaEntita).
// Due plugin che parlano della stessa entità producono la stessa impronta, e
// il grafo si unisce da sé.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"go-va-continous-scanner/plugincontract"
)

// PortaRelazioni e TipoRelazioni sono il nome e il tipo convenzionali della
// porta delle relazioni.
const (
	PortaRelazioni = "relations"
	TipoRelazioni  = "relations"
)

// Tetti delle relazioni: quante se ne leggono, quanto e' grande una, quanto
// e' grande il grafo che la console disegna.
const (
	MaxRelazioni     = 20000
	maxAttributi     = 32
	maxAttributiByte = 4 << 10
	maxEtichetta     = 256
	MaxNodiGrafo     = 500
	MaxArchiGrafo    = 2000
	maxTipoRelazione = 64
)

// Tipi di relazione condivisi. Un plugin puo' usarne altri, in kebab-case:
// questi sono quelli che exposure-graph sa interpretare.
const (
	// RelEspone: un asset espone un servizio (asset → servizio).
	RelEspone = "exposes"
	// RelEsegue: un workload esegue un'immagine (workload → immagine).
	RelEsegue = "runs"
	// RelGiraSu: un workload gira su un nodo o un host (workload → nodo).
	RelGiraSu = "runs-on"
	// RelInstrada: traffico instradato (load balancer, ingress → servizio).
	RelInstrada = "routes-to"
	// RelPuoAssumere: un'identita' puo' assumere un ruolo (identita' → ruolo).
	RelPuoAssumere = "can-assume"
	// RelAccede: un'identita' o un workload accede a una risorsa.
	RelAccede = "can-access"
	// RelMembro: appartenenza (asset → gruppo, utente → gruppo).
	RelMembro = "member-of"
	// RelHaFinding: un'entita' ha un finding (entita' → impronta del finding).
	RelHaFinding = "has-finding"
)

// TipoInternet e' il tipo dell'entita' "internet": l'origine dei percorsi
// d'attacco di exposure-graph. Un arco da internet (DaInternet) dice che il
// capo di destinazione e' raggiungibile dalla rete pubblica: un load
// balancer pubblico, un security group aperto a 0.0.0.0/0, un bucket
// pubblico. exposure-graph tratta come internet ogni capo di tipo
// "internet", qualunque sia il suo identificativo.
const TipoInternet = "internet"

// ImprontaInternet e' l'impronta dell'entita' internet.
func ImprontaInternet() string { return ImprontaEntita(TipoInternet, TipoInternet) }

// DaInternet costruisce una relazione da internet a un'entita': di solito
// RelEspone o RelInstrada (raggiungibile), RelAccede per una risorsa
// pubblica (un bucket leggibile da chiunque).
func DaInternet(tipo, dstTipo, dstID string) Relazione {
	return NuovaRelazione(TipoInternet, TipoInternet, tipo, dstTipo, dstID)
}

// Relazione e' un arco orientato fra due impronte.
type Relazione struct {
	// Src e Dst sono le impronte dei capi: 32 cifre esadecimali minuscole.
	Src string `json:"src"`
	Dst string `json:"dst"`
	// Tipo e' il tipo di relazione, in kebab-case: "exposes", "runs-on"...
	Tipo string `json:"type"`
	// Attributi sono dati dell'arco (porta, namespace, permessi). Facoltativi,
	// al massimo 32 chiavi e 4 KiB.
	Attributi map[string]any `json:"attributes,omitempty"`
	// Etichette e tipi dei capi, per disegnare il grafo senza dover risalire
	// alle entita'. Facoltativi.
	SrcLabel string `json:"src_label,omitempty"`
	DstLabel string `json:"dst_label,omitempty"`
	SrcKind  string `json:"src_kind,omitempty"`
	DstKind  string `json:"dst_kind,omitempty"`
}

var (
	improntaValida = regexp.MustCompile(`^[0-9a-f]{32}$`)
	kebabValido    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
)

// ImprontaEntita e' l'impronta di un'entita' che non e' un finding: il tipo
// ("asset", "service", "workload", "image", "identity"...) e l'identificativo,
// senza distinzione fra maiuscole e minuscole come l'asset di un finding. Il
// separatore iniziale la tiene distinta da qualunque impronta di finding.
func ImprontaEntita(tipo, id string) string {
	h := sha256.Sum256([]byte("entity\x00" + tipo + "\x00" + strings.ToLower(strings.TrimSpace(id))))
	return hex.EncodeToString(h[:16])
}

// NuovaRelazione costruisce una relazione fra due entita', con impronte,
// etichette e tipi dei capi.
func NuovaRelazione(srcTipo, srcID, tipo, dstTipo, dstID string) Relazione {
	return Relazione{
		Src: ImprontaEntita(srcTipo, srcID), Dst: ImprontaEntita(dstTipo, dstID), Tipo: tipo,
		SrcLabel: srcID, DstLabel: dstID, SrcKind: srcTipo, DstKind: dstTipo,
	}
}

// VersoFinding costruisce una relazione has-finding da un'entita' a un
// finding: il capo di destinazione e' l'impronta del finding, quella con cui
// l'host lo conosce.
func VersoFinding(srcTipo, srcID string, f plugincontract.Finding) Relazione {
	return Relazione{
		Src: ImprontaEntita(srcTipo, srcID), Dst: f.Fingerprint(), Tipo: RelHaFinding,
		SrcLabel: srcID, DstLabel: Tronca(f.Title, maxEtichetta), SrcKind: srcTipo, DstKind: "finding",
	}
}

// Chiave identifica la relazione: due relazioni con gli stessi capi e lo
// stesso tipo sono la stessa.
func (r Relazione) Chiave() string { return r.Src + "\x00" + r.Tipo + "\x00" + r.Dst }

// Valida controlla impronte, tipo e tetti; ripulisce etichette e tipi dei
// capi dai caratteri di controllo e li accorcia.
func (r *Relazione) Valida() error {
	r.Src = strings.ToLower(strings.TrimSpace(r.Src))
	r.Dst = strings.ToLower(strings.TrimSpace(r.Dst))
	if !improntaValida.MatchString(r.Src) || !improntaValida.MatchString(r.Dst) {
		return fmt.Errorf("src e dst devono essere impronte di 32 cifre esadecimali")
	}
	if len(r.Tipo) > maxTipoRelazione || !kebabValido.MatchString(r.Tipo) {
		return fmt.Errorf("type %q non valido: atteso kebab-case, al massimo %d caratteri", Tronca(r.Tipo, 80), maxTipoRelazione)
	}
	if len(r.Attributi) > maxAttributi {
		return fmt.Errorf("attributes: %d chiavi, al massimo %d", len(r.Attributi), maxAttributi)
	}
	if len(r.Attributi) > 0 {
		b, err := json.Marshal(r.Attributi)
		if err != nil || len(b) > maxAttributiByte {
			return fmt.Errorf("attributes oltre %d byte o non serializzabili", maxAttributiByte)
		}
	}
	r.SrcLabel, r.DstLabel = etichetta(r.SrcLabel), etichetta(r.DstLabel)
	for _, k := range []*string{&r.SrcKind, &r.DstKind} {
		if *k != "" && (len(*k) > maxTipoRelazione || !kebabValido.MatchString(*k)) {
			*k = ""
		}
	}
	return nil
}

// etichetta toglie i caratteri di controllo e accorcia.
func etichetta(s string) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, strings.TrimSpace(s))
	return Tronca(s, maxEtichetta)
}

// RelazioniData converte le relazioni nel formato di Output.Data.
func RelazioniData(rs []Relazione) []any {
	out := make([]any, 0, len(rs))
	for _, r := range rs {
		m := map[string]any{"src": r.Src, "dst": r.Dst, "type": r.Tipo}
		if len(r.Attributi) > 0 {
			m["attributes"] = r.Attributi
		}
		for k, v := range map[string]string{"src_label": r.SrcLabel, "dst_label": r.DstLabel, "src_kind": r.SrcKind, "dst_kind": r.DstKind} {
			if v != "" {
				m[k] = v
			}
		}
		out = append(out, m)
	}
	return out
}
