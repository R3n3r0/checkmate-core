package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// decidiBersagli è il controllo dei bersagli, dopo le regole "nega"; false
// se non si applica alla richiesta (non net:private, workflow comune
// lanciato da chi non lavora per team, modalità off) e la decisione resta
// quella di compatibilità.
func (i *Insieme) decidiBersagli(r Richiesta) (Decisione, bool) {
	if i == nil || !slices.Contains(r.Effetti, EffettoRetePrivata) {
		return Decisione{}, false
	}
	c, ok := teamDelControllo(r)
	if !ok {
		return Decisione{}, false
	}
	regola := c.regola
	if i.modiIgnoti {
		return Decisione{Esito: EsitoConsenti, Regola: regola, SoloRegistra: true,
			Motivo: "solo registra: le modalità del controllo dei bersagli non sono state lette dal DB, i bersagli non si sono controllati"}, true
	}
	modo := i.modalitaDei(c.team)
	if modo != ModalitaRegistra && modo != ModalitaApplica {
		return Decisione{}, false
	}
	ambiti := i.ambitiDei(c.team)
	ng := &AmbitiNetguard{Modalita: modo, Voci: vociDi(ambiti)}
	if r.SenzaAmbiti {
		// netguard non può avere gli ambiti: in applica le connessioni che
		// il plugin decide da sé non avrebbero controllo.
		m := "il plugin non può ricevere gli ambiti autorizzati per le sue connessioni (gira nel processo dell'host come .so, il suo SDK non li conosce, o chiede il proxy netguard e l'host l'ha spento con PLUGIN_NETGUARD_PROXY=0): con la modalità applica non parte"
		if modo == ModalitaRegistra {
			return Decisione{Esito: EsitoConsenti, Regola: RegolaFuoriDaNetguard, SoloRegistra: true, Motivo: "solo registra: avrebbe negato: " + m, Netguard: ng}, true
		}
		return Decisione{Esito: EsitoNega, Regola: RegolaFuoriDaNetguard, Motivo: m}, true
	}
	var fuori []string
	for _, b := range r.Bersagli {
		if !nell(ambiti, b) {
			fuori = append(fuori, b)
		}
	}
	if len(fuori) == 0 && !r.BersagliIncompleti && len(r.BersagliAmbigui) == 0 {
		m := fmt.Sprintf("%d bersagli negli ambiti autorizzati", len(r.Bersagli))
		switch len(r.Bersagli) {
		case 0:
			// Il controllo è preventivo: vede solo ciò che il nodo
			// dichiara, non le connessioni che il plugin decide da sé.
			m = "nessun bersaglio dichiarato nella config o negli ingressi"
		case 1:
			m = "1 bersaglio negli ambiti autorizzati"
		}
		return Decisione{Esito: EsitoConsenti, Regola: regola, Motivo: m, Netguard: ng}, true
	}
	motivo := motivoFuori(fuori, r.BersagliAmbigui, c, len(ambiti) == 0, r.BersagliIncompleti)
	if r.ReteFuoriDaNetguard {
		// Le connessioni fuori da netguard non le ferma nessuno: in applica
		// il controllo preventivo è l'unico, e deve essere pulito.
		regola = RegolaFuoriDaNetguard
		motivo = "il plugin fa rete anche fuori da netguard (raw_network), che non può fermarne le connessioni: in applica parte solo con tutti i bersagli dichiarati e verificati; " + motivo
	}
	if modo == ModalitaRegistra {
		return Decisione{Esito: EsitoConsenti, Regola: regola, SoloRegistra: true, Motivo: "solo registra: avrebbe negato: " + motivo, Netguard: ng}, true
	}
	return Decisione{Esito: EsitoNega, Regola: regola, Motivo: motivo}, true
}

// vociDi sono i modelli come testo (Modello.String), senza doppioni e in
// ordine: le voci degli ambiti per netguard. Mai nil.
func vociDi(ambiti []Modello) []string {
	out := make([]string, 0, len(ambiti))
	for _, m := range ambiti {
		out = append(out, m.String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nell dice se il bersaglio b sta in almeno uno degli ambiti: una rete
// (CIDR nel campo) con CorrispondeRete, un host o un indirizzo con
// Corrisponde. Il confronto è sul testo, senza DNS.
func nell(ambiti []Modello, b string) bool {
	if strings.Contains(b, "/") {
		rete, err := netip.ParsePrefix(b)
		if err != nil {
			return false
		}
		rete = senzaMapped(rete.Masked())
		return slices.ContainsFunc(ambiti, func(m Modello) bool { return m.CorrispondeRete(rete) })
	}
	h := strings.ToLower(strings.TrimSuffix(b, "."))
	return slices.ContainsFunc(ambiti, func(m Modello) bool { return m.Corrisponde(h) })
}

// senzaMapped porta una rete IPv4-mapped (::ffff:10.0.0.0/120) alla rete
// IPv4 corrispondente, come Corrisponde fa con gli indirizzi.
func senzaMapped(p netip.Prefix) netip.Prefix {
	if !p.Addr().Is4In6() || p.Bits() < 96 {
		return p
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
}

// motivoFuori spiega perché i bersagli non sono negli ambiti dei team di c
// (quello del workflow, o quelli di chi lancia un workflow comune), elencandone
// al massimo maxNelMotivo in ordine; poi i valori ambigui, nell'ordine in
// cui si sono incontrati.
func motivoFuori(fuori, ambigui []string, c controllati, senzaAmbiti, incompleti bool) string {
	var parti []string
	if len(fuori) > 0 {
		fuori = slices.Clone(fuori)
		slices.Sort(fuori)
		elenco := elencoBreve(fuori)
		m := fmt.Sprintf("il bersaglio %s non è negli ambiti autorizzati %s", elenco, c.chi)
		if len(fuori) > 1 {
			m = fmt.Sprintf("i bersagli %s non sono negli ambiti autorizzati %s", elenco, c.chi)
		}
		if senzaAmbiti {
			m += c.senza
		}
		parti = append(parti, m)
	}
	if len(ambigui) > 0 {
		parti = append(parti, "valori che non indicano in modo univoco un host, un indirizzo o una rete (si scrivono come host, host:porta, IP, rete CIDR o URL senza credenziali): "+elencoBreve(ambigui))
	}
	if incompleti {
		parti = append(parti, fmt.Sprintf("troppi bersagli per verificarli tutti (oltre %d): dividi l'ingresso", MaxBersagli))
	}
	return strings.Join(parti, "; ")
}

// elencoBreve unisce i primi maxNelMotivo valori, e dice quanti altri ce
// ne sono.
func elencoBreve(v []string) string {
	elenco := strings.Join(v[:min(len(v), maxNelMotivo)], ", ")
	if altri := len(v) - maxNelMotivo; altri > 0 {
		elenco += fmt.Sprintf(" (e altri %d)", altri)
	}
	return elenco
}
