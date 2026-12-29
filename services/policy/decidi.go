package policy

// Decidi valuta la richiesta con le regole dell'insieme.
//
//   - Basta una regola "nega" che si applica per rifiutare: vince sempre.
//     Se ne valgono più d'una si riporta la più specifica (un team preciso
//     prima di "*"), a parità una delle variabili prima di una del DB, poi
//     quella con l'ID minore, così la stessa richiesta dà sempre la stessa
//     decisione qualunque sia l'ordine delle regole, dei segreti e degli
//     effetti.
//   - Poi, per i nodi net:private dei workflow di un team in modalità
//     "registra" o "applica", il controllo dei bersagli sugli ambiti
//     autorizzati (decidiBersagli, in ambiti.go), con la regola
//     "bersagli:<team>". Se nega, è una negazione anche quando una regola
//     "approvazione" si applica: un'approvazione non porta un bersaglio
//     dentro gli ambiti.
//   - Poi basta una regola "approvazione" che si applica (la più specifica,
//     con lo stesso ordine delle "nega") perché il nodo aspetti
//     un'approvazione (§3.3, punto 3; passo 7). La decisione porta gli
//     ambiti del controllo dei bersagli, se c'è (Netguard, SoloRegistra):
//     approvato, il nodo parte con quelli.
//   - Altrimenti decide il controllo dei bersagli, se vale per il nodo, o
//     si consente con RegolaCompatibilita, come prima della policy (§6,
//     passo 3).
//
// Le finestre temporali delle regole si valutano a Richiesta.Quando, o
// all'ora attuale se è zero: chi costruisce la richiesta la imposta
// (nodo.Richiesta, con un orologio che i test possono sostituire), e una
// richiesta senza ora non salta una regola "nega" che vale adesso.
//
// Senza regole "approvazione" la decisione è quella di prima del passo 7.
// Dal §1.4 di docs/DESIGN-AUDIT-PRODOTTO.md, fra le regole "nega" e il
// controllo dei bersagli c'è lo stadio deterministico dell'ingaggio
// (decidiIngaggio, ingaggio.go), quando il run è legato a un ingaggio
// (Richiesta.Ingaggio): fuori-perimetro ⇒ nega, fuori-finestra o intrusività
// oltre la soglia ⇒ approvazione. Nega vince sempre (rispetto alle regole, al
// controllo dei bersagli e all'ingaggio); il perimetro dell'ingaggio
// confluisce in Decisione.Netguard. Senza ingaggio la decisione è identica a
// prima.
func (i *Insieme) Decidi(r Richiesta) Decisione {
	if reg, s := i.prima(EsitoNega, r); reg != nil {
		return Decisione{Esito: EsitoNega, Regola: reg.ID, Motivo: reg.motivo(r, s)}
	}
	ing, haIngaggio := decidiIngaggio(r)
	if haIngaggio && ing.Esito == EsitoNega {
		return ing
	}
	db, haBersagli := i.decidiBersagli(r)
	if haBersagli && db.Esito == EsitoNega {
		return db
	}
	// Decisione "di base", come prima dell'ingaggio: regole "approvazione",
	// poi controllo dei bersagli, poi compatibilità.
	regAppr, sAppr := i.prima(EsitoApprovazione, r)
	var base Decisione
	switch {
	case regAppr != nil:
		base = Decisione{Esito: EsitoApprovazione, Regola: regAppr.ID, Motivo: regAppr.motivo(r, sAppr)}
		if haBersagli {
			base.Netguard, base.SoloRegistra = db.Netguard, db.SoloRegistra
			if db.SoloRegistra {
				base.Motivo += " (controllo dei bersagli, " + db.Motivo + ")"
			}
		}
	case haBersagli:
		base = db
	default:
		base = Decisione{Esito: EsitoConsenti, Regola: RegolaCompatibilita, Motivo: motivoCompatibilita}
	}
	if !haIngaggio {
		return base
	}
	return fondiIngaggio(base, ing)
}

// fondiIngaggio fonde la decisione di base (regole + controllo dei bersagli)
// con quella dello stadio dell'ingaggio (consenti o approvazione; la nega è
// già uscita prima). L'esito è il più severo dei due (approvazione se almeno
// uno la chiede).
//
// Il perimetro runtime è il perimetro dell'ingaggio come TETTO, non l'unione
// con gli ambiti del team: a runtime netguard ferma le connessioni che il
// plugin sceglie da sé (redirect, link seguiti, host scoperti), e un run legato
// a un ingaggio non deve mai poter raggiungere host del team fuori dal
// perimetro approvato. Unire le voci le allargherebbe all'unione
// ingaggio∪ambiti-team, in contrasto col controllo preventivo dei bersagli
// (che è un'intersezione: un bersaglio dichiarato deve stare sia nell'ingaggio
// sia negli ambiti del team). Si tiene quindi solo ing.Netguard (sempre
// applica), così il runtime non eccede mai il perimetro approvato. L'ingaggio
// impone applica, quindi la decisione non è mai SoloRegistra. Il motivo parte
// dall'ingaggio e cita la base quando aggiunge qualcosa (un'approvazione o un
// "solo registra").
func fondiIngaggio(base, ing Decisione) Decisione {
	d := ing
	if base.Esito == EsitoApprovazione || ing.Esito == EsitoApprovazione {
		d.Esito = EsitoApprovazione
	} else {
		d.Esito = EsitoConsenti
	}
	d.Netguard = ing.Netguard
	d.SoloRegistra = false
	if base.Regola != "" && base.Regola != RegolaCompatibilita {
		switch {
		case base.Esito == EsitoApprovazione:
			d.Motivo += " (anche: " + base.Motivo + ")"
		case base.SoloRegistra:
			d.Motivo += " (controllo dei bersagli, " + base.Motivo + ")"
		}
	}
	return d
}

// prima ritorna la regola con l'esito dato che si applica alla richiesta,
// la più specifica se ne valgono più d'una (piuSpecifica), e ciò che l'ha
// fatta applicare; nil se nessuna.
func (i *Insieme) prima(esito Esito, r Richiesta) (*Regola, scatto) {
	var scelta *Regola
	var perche scatto
	if i == nil {
		return nil, perche
	}
	for k := range i.regole {
		reg := &i.regole[k]
		if reg.Esito != esito {
			continue
		}
		s, ok := reg.siApplica(r)
		if !ok {
			continue
		}
		if scelta == nil || piuSpecifica(reg, scelta) {
			scelta, perche = reg, s
		}
	}
	return scelta, perche
}

// piuSpecifica dice se a va riportata al posto di b.
func piuSpecifica(a, b *Regola) bool {
	if sa, sb := a.Team != "*", b.Team != "*"; sa != sb {
		return sa
	}
	if ea, eb := a.Origine == OrigineEnv, b.Origine == OrigineEnv; ea != eb {
		return ea
	}
	return a.ID < b.ID
}
