package agent

import (
	"slices"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// LimitaAlTetto ritorna il perimetro ristretto al tetto: tiene solo le voci di
// config interamente contenute negli ambiti tetto, conservandone testo e
// ordine. È la fonte autorevole dei target quando il run è legato a un ingaggio
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.7): il perimetro effettivo dell'agente non è
// mai più ampio del perimetro approvato dell'ingaggio. Un perimetro di config o
// un tetto vuoto danno un perimetro vuoto (nessuna destinazione ammessa): chi
// chiama tratta il vuoto come fail-closed. Riusa il matching di policy
// (Corrisponde/CorrispondeRete), senza DNS, come il resto del perimetro.
func (p *Perimetro) LimitaAlTetto(tetto []policy.Modello) *Perimetro {
	out := &Perimetro{}
	for i, m := range p.modelli {
		if contenutoNel(m, tetto) {
			out.modelli = append(out.modelli, m)
			out.voci = append(out.voci, p.voci[i])
		}
	}
	return out
}

// contenutoNel dice se il modello di config m è INTERAMENTE coperto da almeno
// un modello del tetto, senza DNS:
//   - un nome o un indirizzo esatto: un modello del tetto che lo ammette
//     (Corrisponde);
//   - una rete CIDR: un modello del tetto che la contiene tutta
//     (CorrispondeRete);
//   - *.dominio (sottodomini): solo un *.dominio del tetto uguale o più ampio
//     (lo stesso dominio o un suo sovra-dominio), perché un insieme aperto di
//     sottodomini non è coperto da un host o un indirizzo esatto.
func contenutoNel(m policy.Modello, tetto []policy.Modello) bool {
	switch m.Tipo {
	case policy.ModelloNome:
		return slices.ContainsFunc(tetto, func(t policy.Modello) bool { return t.Corrisponde(m.Nome) })
	case policy.ModelloIndirizzo:
		return slices.ContainsFunc(tetto, func(t policy.Modello) bool { return t.Corrisponde(m.Indirizzo.String()) })
	case policy.ModelloRete:
		return slices.ContainsFunc(tetto, func(t policy.Modello) bool { return t.CorrispondeRete(m.Rete) })
	case policy.ModelloSottodomini:
		return slices.ContainsFunc(tetto, func(t policy.Modello) bool { return sottodominiCoperti(m.Nome, t) })
	}
	return false
}

// sottodominiCoperti dice se *.dominio è coperto dal modello t del tetto: t deve
// essere *.dominio uguale, o *.<sovra-dominio> (così *.a.example.com è coperto
// da *.example.com). Un host o un indirizzo esatto non coprono un insieme aperto
// di sottodomini.
func sottodominiCoperti(dominio string, t policy.Modello) bool {
	if t.Tipo != policy.ModelloSottodomini {
		return false
	}
	return dominio == t.Nome || strings.HasSuffix(dominio, "."+t.Nome)
}
