// lan-discovery scopre i dispositivi del segmento di rete dello scanner con i
// protocolli di scoperta che i dispositivi parlano da soli, senza login e
// senza mai rispondere al posto di qualcuno:
//
//   - NBNS NBSTAT (RFC 1002) in unicast su UDP 137: nome NetBIOS, gruppo di
//     lavoro o dominio, ruoli (file server, controller di dominio) e MAC;
//   - mDNS/DNS-SD (RFC 6762 e 6763) in unicast su UDP 5353: tipi di servizio,
//     istanze con porta e hostname .local;
//   - SSDP (UPnP) in unicast su UDP 1900, e il descrittore XML del
//     dispositivo, scaricato solo dall'IP che ha risposto;
//   - WS-Discovery in unicast su UDP 3702: tipi (stampante, telecamera
//     ONVIF, computer) e scope.
//
// Con passive, ascolta per un tempo dato le query LLMNR, NBT-NS e mDNS che
// gli host del segmento mandano: chi le manda si fa avvelenare da Responder.
// L'ascolto non risponde mai. La porta 137 vuole CAP_NET_BIND_SERVICE, che il
// plugin dichiara e che l'amministratore concede a lui solo (vedi
// docs/plugin-dev/05-sandbox.md): senza, l'ascolto NBT-NS non parte e il
// result lo dice.
//
// Ogni datagramma e ogni richiesta HTTP passano da netguard.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

// --- esecuzione ---

func (lanDiscovery) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	elenco, err := voci(o, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	bersagli, avvisi, err := risolviBersagli(ctx, elenco, risolviNome)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Tempo massimo: gli invii al rate dato per ogni sonda e giro, le attese,
	// i descrittori UPnP e l'ascolto passivo, che gira in parallelo.
	giri := time.Duration(o.ritentativi + 1)
	attivo := time.Duration(len(o.sonde))*giri*(time.Duration(len(bersagli))*o.intervallo+o.timeout) +
		time.Duration(len(bersagli))*o.intervallo + o.timeout + 2*time.Minute
	totale := attivo
	if o.passivo && o.durata+10*time.Second > totale {
		totale = o.durata + 10*time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, totale)
	defer cancel()

	sc := &Scoperta{Avvisi: avvisi, bersagli: bersagli, indice: map[netip.Addr]*Dispositivo{}}
	sc.prepara()
	var passivo chan *Passivo
	if o.passivo {
		passivo = make(chan *Passivo, 1)
		go func() { passivo <- Ascolta(ctx, o, sc.inScope) }()
	}
	Sonda(ctx, o, sc)
	if passivo != nil {
		sc.Passivo = <-passivo
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("interrotto: %w", err)
	}

	fs := Valuta(sc)
	completo, motivo := sc.Completo(o)
	if !completo {
		sc.Avvisi = append(sc.Avvisi, "uscita findings non emessa: "+motivo)
	}
	dati := map[string]any{
		"result":   sc.mappa(o, completo),
		"devices":  sc.dispositivi(),
		"hosts":    sc.host(),
		"services": sc.servizi(),
	}
	if completo {
		findingkit.Ordina(fs)
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	render, _ := json.Marshal(map[string]any{"rows": sc.righe(), "warnings": sc.Avvisi})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// --- utilita' ---

func contiene(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// pulisci toglie i caratteri di controllo e taglia: i testi arrivano dalla
// rete e finiscono in titoli, evidence e tabella.
func pulisci(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return findingkit.Tronca(strings.TrimSpace(s), n)
}

// aggiungiUnico aggiunge s a xs se non c'e' e se xs ha meno di max voci.
func aggiungiUnico(xs []string, s string, max int) []string {
	if s == "" || contiene(xs, s) || len(xs) >= max {
		return xs
	}
	return append(xs, s)
}

func ordinate(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func main() { serve.Serve(lanDiscovery{}) }
