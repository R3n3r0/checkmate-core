package enrich

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strings"
)

// Finding in ingresso

// Ingresso sono i finding arrivati sulla porta "findings".
type Ingresso struct {
	// Presente dice se la porta ha portato un valore.
	Presente bool
	// Findings sono i finding validi, nell'ordine di arrivo.
	Findings []plugincontract.Finding
	// Scartati sono gli elementi che non sono finding validi.
	Scartati int
}

// LeggiFindings legge la porta "findings". Accetta la lista dei finding (la
// forma di FindingsData), una slice tipizzata (runtime .so), un singolo
// finding, e una lista di liste (l'uscita di collect dopo un ciclo).
func LeggiFindings(dati map[string]any) (Ingresso, error) {
	var in Ingresso
	v, ok := dati[PortaFindings]
	if !ok || v == nil {
		return in, nil
	}
	in.Presente = true
	b, err := json.Marshal(v)
	if err != nil {
		return in, fmt.Errorf("finding in ingresso non serializzabili")
	}
	var elementi []json.RawMessage
	if err := json.Unmarshal(b, &elementi); err != nil {
		// Un oggetto solo.
		elementi = []json.RawMessage{b}
	}
	for _, e := range elementi {
		if t := bytes.TrimSpace(e); len(t) > 0 && t[0] == '[' {
			var dentro []json.RawMessage
			if json.Unmarshal(t, &dentro) == nil {
				if len(in.Findings)+len(dentro) > MaxFindingsIngresso {
					return in, fmt.Errorf("troppi finding in ingresso (massimo %d)", MaxFindingsIngresso)
				}
				for _, d := range dentro {
					in.aggiungi(d)
				}
				continue
			}
		}
		if len(in.Findings) >= MaxFindingsIngresso {
			return in, fmt.Errorf("troppi finding in ingresso (massimo %d)", MaxFindingsIngresso)
		}
		in.aggiungi(e)
	}
	return in, nil
}

func (in *Ingresso) aggiungi(raw json.RawMessage) {
	var f plugincontract.Finding
	if err := json.Unmarshal(raw, &f); err != nil || !f.Normalize() {
		in.Scartati++
		return
	}
	in.Findings = append(in.Findings, f)
}

// Copia ritorna una copia del finding con evidence e references propri, che
// si possono modificare senza toccare l'originale.
func Copia(f plugincontract.Finding) plugincontract.Finding {
	if f.Evidence != nil {
		ev := make(map[string]any, len(f.Evidence)+1)
		for k, v := range f.Evidence {
			ev[k] = v
		}
		f.Evidence = ev
	}
	if f.References != nil {
		f.References = append([]string(nil), f.References...)
	}
	return f
}

// Arricchisci aggiunge l'intel di una fonte al finding: evidence[fonte] =
// ev, i riferimenti in coda (senza doppioni, al massimo MaxRiferimenti), e la
// gravita' portata ad almeno minima. Ritorna true se la gravita' e' salita.
// Asset, kind e key non cambiano: l'impronta resta la stessa.
func Arricchisci(f *plugincontract.Finding, fonte string, ev map[string]any, rif []string, minima plugincontract.Severity) bool {
	if len(ev) > 0 {
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		f.Evidence[fonte] = ev
	}
	for _, r := range rif {
		if len(f.References) >= MaxRiferimenti {
			break
		}
		if (strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://")) && !contiene(f.References, r) {
			f.References = append(f.References, r)
		}
	}
	if minima.Valid() && minima.Rank() > f.Severity.Rank() {
		f.Severity = minima
		return true
	}
	return false
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Insieme accumula finding per impronta, nell'ordine di arrivo. Un finding
// con un'impronta gia' presente viene fuso: gravita' piu' alta, evidence e
// references uniti (quelli gia' presenti hanno la precedenza).
type Insieme struct {
	lista  []plugincontract.Finding
	indice map[string]int
}

// Aggiungi mette f nell'insieme e ritorna l'indice.
func (s *Insieme) Aggiungi(f plugincontract.Finding) int {
	if s.indice == nil {
		s.indice = map[string]int{}
	}
	fp := f.Fingerprint()
	i, ok := s.indice[fp]
	if !ok {
		s.indice[fp] = len(s.lista)
		s.lista = append(s.lista, Copia(f))
		return len(s.lista) - 1
	}
	g := &s.lista[i]
	if f.Severity.Rank() > g.Severity.Rank() {
		g.Severity = f.Severity
	}
	for k, v := range f.Evidence {
		if g.Evidence == nil {
			g.Evidence = map[string]any{}
		}
		if _, c := g.Evidence[k]; !c {
			g.Evidence[k] = v
		}
	}
	Arricchisci(g, "", nil, f.References, "")
	if g.Port == 0 && f.Port != 0 {
		g.Port, g.Protocol = f.Port, f.Protocol
	}
	return i
}

// Trova ritorna l'indice del finding con l'impronta di f, o -1.
func (s *Insieme) Trova(f plugincontract.Finding) int {
	if i, ok := s.indice[f.Fingerprint()]; ok {
		return i
	}
	return -1
}

// Elemento ritorna un puntatore al finding i-esimo.
func (s *Insieme) Elemento(i int) *plugincontract.Finding { return &s.lista[i] }

// Lista ritorna i finding.
func (s *Insieme) Lista() []plugincontract.Finding { return s.lista }

// Len e' il numero di finding.
func (s *Insieme) Len() int { return len(s.lista) }

// Emetti scrive le porte dei finding secondo la regola del pacchetto:
//
//   - completo (la fonte ha risposto per tutto): "findings" con tutti i
//     finding (passati e propri) e "matched" con quelli toccati, se ce ne sono;
//   - altrimenti nessun "findings", e i finding in ingresso invariati su
//     "unchecked".
//
// guardato dice se il nodo aveva qualcosa da controllare: la porta findings
// in ingresso ha portato un valore, o sono arrivati asset propri.
func Emetti(dati map[string]any, in Ingresso, tutti, toccati []plugincontract.Finding, guardato, completo bool) {
	if guardato && completo {
		dati[PortaFindings] = plugincontract.FindingsData(tutti)
		if len(toccati) > 0 {
			dati[PortaToccati] = plugincontract.FindingsData(toccati)
		}
		return
	}
	if in.Presente {
		dati[PortaNonControllati] = plugincontract.FindingsData(in.Findings)
	}
}
