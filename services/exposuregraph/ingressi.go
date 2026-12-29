package exposuregraph

// Raccolta degli ingressi del grafo: i finding dello storico e del run, le
// relazioni, le impronte soppresse.

import (
	"fmt"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// kindIgnorato dice se k è un kind derivato, proprio o altrui: un rischio o una
// correlazione non sono una debolezza in più dei finding da cui vengono.
// Sono quelli di findingkit.Derivato, compreso il proprio attack-path.
func kindIgnorato(k string) bool { return k == KindPercorso || findingkit.Derivato(k) }

// voce è un finding come serve al grafo, dallo storico o dal run.
type voce struct {
	fp, asset, host, kind, key, titolo string
	sev                                plugincontract.Severity
}

// dati sono gli ingressi del grafo raccolti dalle sorgenti.
type dati struct {
	finding   map[string]*voce
	ordine    []string
	relazioni []findingkit.Relazione
	soppressi map[string]bool
	// ingressi sono le porte del run arrivate; i contatori per sorgente
	// vanno nel riepilogo.
	ingressi                                 int
	findRun, findStorico, relRun, relStorico int
	avvisi                                   []string
	// incompleto: un tetto o un ingresso mancante, findings non si emette.
	incompleto bool
}

func (d *dati) avvisa(s string) { d.avvisi = append(d.avvisi, s) }

// aggiungi tiene un finding per impronta, con la gravità più alta: la regola
// dell'host, così il grafo vede gli stessi finding dello storico.
func (d *dati) aggiungi(v *voce) {
	if kindIgnorato(v.kind) {
		return
	}
	if d.finding == nil {
		d.finding = map[string]*voce{}
	}
	if cur, ok := d.finding[v.fp]; ok {
		if v.sev.Rank() > cur.sev.Rank() {
			cur.sev = v.sev
		}
		return
	}
	d.finding[v.fp] = v
	d.ordine = append(d.ordine, v.fp)
}

func voceDi(f plugincontract.Finding) *voce {
	return &voce{
		fp: f.Fingerprint(), asset: f.Asset, host: plugincontract.HostOf(f.Asset), kind: f.Kind, key: f.Key,
		titolo: f.Title, sev: f.Severity,
	}
}

func (d *dati) aggiungiStorico(f dto.FindingDTO) {
	v := voceDi(plugincontract.Finding{Asset: f.Asset, Kind: f.Kind, Key: f.Key, Title: f.Title,
		Severity: plugincontract.Severity(f.Severity)})
	v.fp = f.Fingerprint
	if f.Host != "" {
		v.host = f.Host
	}
	d.findStorico++
	d.aggiungi(v)
}

// leggiIngressi legge le porte findings e relations del run.
func (d *dati) leggiIngressi(data map[string]any) {
	r := findingkit.Raccogli(data, PortFindings)
	if len(r.Porte) > 0 {
		d.ingressi++
	}
	if r.Oltre > 0 {
		d.avvisa(fmt.Sprintf("%d finding in ingresso oltre il tetto di %d: findings non emessa", r.Oltre, findingkit.MaxFinding))
		d.incompleto = true
	}
	for _, f := range r.Finding {
		d.findRun++
		d.aggiungi(voceDi(f))
	}
	if v, ok := data[PortRelazioni]; ok && v != nil {
		d.ingressi++
	}
	rr := findingkit.RaccogliRelazioni(data, PortRelazioni)
	if rr.Oltre > 0 {
		d.avvisa(fmt.Sprintf("%d relazioni in ingresso oltre il tetto di %d: findings non emessa", rr.Oltre, findingkit.MaxRelazioni))
		d.incompleto = true
	}
	if rr.Scartate > 0 {
		d.avvisa(fmt.Sprintf("%d relazioni in ingresso non valide, ignorate", rr.Scartate))
	}
	d.relRun = len(rr.Relazioni)
	d.relazioni = append(d.relazioni, rr.Relazioni...)
}
