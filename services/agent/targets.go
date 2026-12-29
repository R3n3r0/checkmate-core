package agent

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// Le destinazioni autorizzate (config "targets") sono il perimetro dell'agente:
// ogni argomento di una tool call che indica un bersaglio deve stare qui
// dentro, altrimenti la chiamata viene rifiutata prima di arrivare al plugin.
// È la difesa principale contro un banner ostile che convince il modello a
// scansionare altro (169.254.169.254, la rete interna, un terzo qualunque).
//
// Forme ammesse, una per riga (o separate da virgole):
//
//	example.com        solo quel nome, non i sottodomini
//	*.example.com      i sottodomini di example.com, non example.com stesso
//	203.0.113.10       un indirizzo IPv4 o IPv6
//	203.0.113.0/24     una rete (al massimo /16 in IPv4, /112 in IPv6)
//
// Un nome NON autorizza gli indirizzi in cui si risolve, e un indirizzo non
// autorizza i nomi che vi puntano: il confronto è sul testo, senza DNS, così
// la decisione è deterministica e non dipende da chi controlla la zona.

// Le reti in targets hanno al massimo /16 in IPv4 e /112 in IPv6: lo stesso
// tetto di nmap-scan (65536 indirizzi), che rifiuta soprattutto 0.0.0.0/0.
// Lettura e confronto delle voci sono quelli di policy.OpzioniPerimetro.

// maxTargets limita le voci del perimetro.
const maxTargets = 256

// Perimetro è l'insieme delle destinazioni autorizzate, già analizzato.
type Perimetro struct {
	modelli []policy.Modello
	// voci sono le voci originali normalizzate, nell'ordine della config.
	voci []string
}

// voceCopribile dice se una voce può essere "coperta" da una chiamata: solo
// nomi e indirizzi esatti. Una wildcard o una rete descrivono un insieme
// aperto, che nessuna sequenza di chiamate può dire di aver visto per intero.
func (p *Perimetro) voceCopribile(v string) bool {
	for _, m := range p.modelli {
		switch m.Tipo {
		case policy.ModelloNome:
			if m.Nome == v {
				return true
			}
		case policy.ModelloIndirizzo:
			if a, err := netip.ParseAddr(v); err == nil && a == m.Indirizzo {
				return true
			}
		}
	}
	return false
}

// Voci ritorna le voci del perimetro normalizzate.
func (p *Perimetro) Voci() []string { return append([]string(nil), p.voci...) }

// splitVoci divide un testo in voci: righe, virgole e spazi separano; le
// righe che iniziano con # sono commenti.
func splitVoci(testo string) []string {
	var out []string
	for _, riga := range strings.Split(testo, "\n") {
		riga = strings.TrimSpace(riga)
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		for _, f := range strings.FieldsFunc(riga, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
	}
	return out
}

// ParsePerimetro analizza le voci di targets.
func ParsePerimetro(voci []string) (*Perimetro, error) {
	p := &Perimetro{}
	visti := map[string]bool{}
	for _, raw := range voci {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			return nil, fmt.Errorf("targets: %w", err)
		}
		if norm := m.String(); !visti[norm] {
			visti[norm] = true
			p.modelli = append(p.modelli, m)
			p.voci = append(p.voci, norm)
		}
	}
	if len(p.voci) == 0 {
		return nil, fmt.Errorf("targets è obbligatorio: indica gli host, i domini o le reti che l'agente può verificare")
	}
	if len(p.voci) > maxTargets {
		return nil, fmt.Errorf("targets: al massimo %d voci (sono %d)", maxTargets, len(p.voci))
	}
	return p, nil
}

// Destinazione è un valore di un argomento ricondotto all'host (o alla rete)
// che indica.
type Destinazione struct {
	Valore string // il valore originale
	Host   string // hostname normalizzato o indirizzo; vuoto per una rete
	Rete   netip.Prefix
}

// estraiDestinazione riconduce un valore scritto dal modello per un campo di
// tipo tipo (x-target, o policy.TipoDelCampo) all'host o alla rete che
// indica, con policy.BersaglioDi: la stessa lettura del controllo dei
// bersagli, che rifiuta ciò che due parser leggerebbero in modi diversi
// (credenziali in una URL, nome/N, porte non numeriche, zone IPv6, nomi di
// una sola etichetta, IP scritti in decimale o esadecimale...). Per un
// campo di tipo email conta il dominio (dns-mail accetta un indirizzo);
// per un'immagine il registry. Ciò che non si riesce a interpretare è un
// errore: nel dubbio la chiamata non parte.
func estraiDestinazione(valore, tipo string) (Destinazione, error) {
	v := strings.TrimSpace(valore)
	d := Destinazione{Valore: valore}
	if v == "" {
		return d, fmt.Errorf("destinazione vuota")
	}
	if strings.EqualFold(tipo, policy.TipoEmail) {
		// Un indirizzo vale il suo dominio, come mailto:; un nome senza
		// "@" è già il dominio.
		if strings.Contains(v, "@") {
			v = "mailto:" + v
		}
		tipo = policy.TipoHost
	}
	h, rete, ok := policy.BersaglioDi(v, tipo)
	if !ok || h == "" {
		return d, fmt.Errorf("destinazione %q ambigua o non valida: indica un host, host:porta, un IP, una rete CIDR o una URL senza credenziali", valore)
	}
	if rete {
		p, err := netip.ParsePrefix(h)
		if err != nil {
			return d, fmt.Errorf("destinazione %q non valida", valore)
		}
		d.Rete = p
		return d, nil
	}
	d.Host = h
	return d, nil
}

// Ammette dice se la destinazione sta nel perimetro e, se sì, quale voce
// esatta copre (vuota se la copre solo una wildcard o una rete).
func (p *Perimetro) Ammette(d Destinazione) (voce string, ok bool) {
	if d.Rete.IsValid() {
		// Prima le reti; una rete /32 (o /128) equivale al suo indirizzo.
		for _, tipo := range []policy.TipoModello{policy.ModelloRete, policy.ModelloIndirizzo} {
			for _, m := range p.modelli {
				if m.Tipo == tipo && m.CorrispondeRete(d.Rete) {
					if tipo == policy.ModelloIndirizzo {
						return m.String(), true
					}
					return "", true
				}
			}
		}
		return "", false
	}
	// Prima le voci esatte, che la chiamata copre, poi wildcard e reti.
	for _, m := range p.modelli {
		if (m.Tipo == policy.ModelloNome || m.Tipo == policy.ModelloIndirizzo) && m.Corrisponde(d.Host) {
			return m.String(), true
		}
	}
	for _, m := range p.modelli {
		if (m.Tipo == policy.ModelloSottodomini || m.Tipo == policy.ModelloRete) && m.Corrisponde(d.Host) {
			return "", true
		}
	}
	return "", false
}

// Descrizione riassume il perimetro per il prompt e le descrizioni dei tool.
func (p *Perimetro) Descrizione() string {
	v := append([]string(nil), p.voci...)
	sort.Strings(v)
	return strings.Join(v, ", ")
}
