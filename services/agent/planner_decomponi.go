package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
)

// pianoModello è la forma che il modello deve restituire: un piano di task.
type pianoModello struct {
	Compiti []compitoModello `json:"compiti"`
}

type compitoModello struct {
	Strumento string `json:"strumento"`
	Obiettivo string `json:"obiettivo"`
	Bersaglio string `json:"bersaglio"`
}

// decomponi trasforma l'uscita del modello (DATO NON FIDATO) nel piano:
// valida ogni task contro il catalogo e il perimetro, classifica recon/offensivo
// dal catalogo (mai dal modello) e fa l'anteprima della policy con l'origine
// dedicata del planner. Un task non valido si scarta con un avviso, senza
// fermare il piano.
func (p *Pianificatore) decomponi(ctx context.Context, cv *configPlannerValida, perimetro *Perimetro, run runctx.Run, uscita string, st *statoPlanner) Piano {
	var piano Piano
	var pm pianoModello
	if err := json.Unmarshal([]byte(estraiJSON(uscita)), &pm); err != nil {
		st.avvisi = append(st.avvisi, "la risposta del modello non è un piano JSON valido: nessun task prodotto")
		return piano
	}
	regole := p.regoleDelPiano()
	for _, cm := range pm.Compiti {
		if len(piano.Compiti) >= cv.maxTask {
			piano.Troncato = true
			st.avvisi = append(st.avvisi, fmt.Sprintf("piano troncato al tetto di %d task (budget)", cv.maxTask))
			break
		}
		idStr := strings.TrimSpace(cm.Strumento)
		sv, ok := cv.strumenti[idStr]
		if !ok {
			st.avvisi = append(st.avvisi, fmt.Sprintf("task scartato: strumento %q non è fra quelli ammessi dalla config", tronca(idStr, 120)))
			continue
		}
		c := Compito{
			N:         len(piano.Compiti) + 1,
			Strumento: sv.ID,
			Obiettivo: tronca(strings.TrimSpace(cm.Obiettivo), maxUscitaTraccia),
		}
		// La natura la decide il catalogo, non il modello.
		if sv.Offensivo {
			c.Tipo, c.Nodo, c.DaGated = TaskOffensivo, sv.ID, true
			piano.Offensivi++
		} else {
			c.Tipo, c.Nodo, c.DaGated = TaskRecon, ID, false
			piano.Recon++
		}
		// Il bersaglio, se indicato, deve stare nel perimetro dell'ingaggio:
		// confronto testuale senza DNS, come il resto del perimetro.
		if b := strings.TrimSpace(cm.Bersaglio); b != "" {
			if dest, err := estraiDestinazione(b, policy.TipoHost); err == nil {
				if _, ammesso := perimetro.Ammette(dest); ammesso {
					c.Bersaglio = b
				} else {
					st.avvisi = append(st.avvisi, fmt.Sprintf("task %d: bersaglio %q fuori dal perimetro dell'ingaggio, ignorato", c.N, tronca(b, 120)))
				}
			} else {
				st.avvisi = append(st.avvisi, fmt.Sprintf("task %d: bersaglio %q non interpretabile, ignorato", c.N, tronca(b, 120)))
			}
		}
		dec := p.anteprimaPolicy(ctx, run, sv.Manifest, sv.ID, c.Bersaglio, regole)
		c.Policy = &dec
		piano.Compiti = append(piano.Compiti, c)
	}
	return piano
}

// anteprimaPolicy dice cosa deciderebbe la policy sul task, con l'ORIGINE
// dedicata del planner (policy.OriginePlanner), come SpiegaPolicy fa per i nodi
// (§5.4). È un'anteprima per la console: la decisione che conta è quella al
// lancio, dove le finestre si valutano all'ora di esecuzione.
func (p *Pianificatore) anteprimaPolicy(ctx context.Context, run runctx.Run, m plugincontract.Manifest, pluginID, bersaglio string, regole *policy.Insieme) DecisionePolicy {
	c := nodo.Chiamata{PluginID: pluginID, Manifest: m, Origine: policy.OriginePlanner, Ora: p.adesso()}
	if n, ok := runctx.NodoDi(ctx); ok {
		c.NodoID = n.ID
	}
	if en, ok := p.inner.Get(pluginID); ok {
		c.SenzaAmbiti = en.SenzaAmbiti
	}
	r := nodo.Richiesta(ctx, c)
	var fuori int
	var forseAltri bool
	if bersaglio != "" && regole.GuardaBersagli() {
		rc := nodo.Bersagli(nil, nil, nodo.Host([]string{bersaglio}), false)
		rc.Nella(&r)
		fuori, forseAltri = rc.Fuori, rc.ForseAltri
	}
	d := regole.Decidi(r)
	reg := DecisionePolicy{Esito: string(d.Esito), Regola: d.Regola, Motivo: nodo.MotivoConTetto(d.Motivo, fuori, forseAltri), SoloRegistra: d.SoloRegistra}
	if scope := nodo.NetScope(d); scope != nil {
		reg.Netguard = scope.Mode
	}
	return reg
}
