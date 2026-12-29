package nodo

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// MotivoConTetto aggiunge al motivo quanti bersagli sono rimasti fuori dal
// tetto (Raccolta.Fuori e Raccolta.ForseAltri), per il registro. Senza
// bersagli fuori il motivo resta quello.
func MotivoConTetto(motivo string, fuori int, forseAltri bool) string {
	switch {
	case fuori == 0 && !forseAltri:
		return motivo
	case fuori == 0:
		return motivo + " (raccolta dei bersagli fermata dai suoi limiti: forse altri non considerati)"
	}
	altri := ""
	if forseAltri {
		altri = ", e forse altri oltre la raccolta"
	}
	return motivo + fmt.Sprintf(" (%d bersagli oltre il tetto di %d non considerati%s)", fuori, policy.MaxBersagli, altri)
}

// Incompleti dice se la raccolta di Bersagli non è completa (Raccolta.Fuori
// e Raccolta.ForseAltri): è policy.Richiesta.BersagliIncompleti.
func Incompleti(fuori int, forseAltri bool) bool { return fuori > 0 || forseAltri }

// Valore è un valore di un campo bersaglio, da ridurre con
// policy.BersaglioDi.
type Valore struct {
	// Campo è il nome del campo da cui viene, per il motivo; vuoto per gli
	// host passati già ridotti (l'agente).
	Campo string
	Testo string
	// Tipo è quello di policy.BersaglioDi (x-target, o policy.TipoDelCampo).
	Tipo string
	// Forma, se non è vuota, dice che il campo non ha una stringa ma un
	// numero, un booleano o un oggetto ("un numero"...): il valore è
	// ambiguo, perché il plugin lo leggerà a modo suo (xform.ToString di
	// 167772161 è un IP per nmap).
	Forma string
	// Facoltativo: il valore non viene da un campo bersaglio ma da una
	// lista fuori da quei campi (HostDegliIngressi li guardava tutti): se
	// BersaglioDi lo riduce a un host si controlla, altrimenti si ignora,
	// come prima.
	Facoltativo bool
}

// Host sono gli host h come valori di policy.TipoHost: l'agente passa le
// destinazioni già ridotte dal perimetro, che BersaglioDi rilegge uguali.
func Host(h []string) []Valore {
	out := make([]Valore, 0, len(h))
	for _, s := range h {
		out = append(out, Valore{Testo: s, Tipo: policy.TipoHost})
	}
	return out
}

// Raccolta sono i bersagli di una chiamata, da mettere nella richiesta con
// Nella.
type Raccolta struct {
	// Bersagli sono gli host, gli indirizzi e le reti, già passati da
	// policy.NormalizzaBersagli.
	Bersagli []string
	// Ambigui descrivono i valori che BersaglioDi non riduce a un host
	// (policy.Richiesta.BersagliAmbigui), al massimo policy.MaxAmbigui.
	Ambigui []string
	// Fuori conta gli host distinti rimasti fuori dal tetto MaxBersagli.
	Fuori int
	// ForseAltri dice che la raccolta si è fermata prima di vedere tutto:
	// i limiti della visita della config o di chi ha raccolto gli altri
	// valori (ValoriDegliIngressi), o più di policy.MaxAmbigui ambigui.
	ForseAltri bool
}

// Nella mette la raccolta nella richiesta: Bersagli, BersagliAmbigui e
// BersagliIncompleti (Incompleti).
func (rc Raccolta) Nella(r *policy.Richiesta) {
	r.Bersagli, r.BersagliAmbigui = rc.Bersagli, rc.Ambigui
	r.BersagliIncompleti = Incompleti(rc.Fuori, rc.ForseAltri)
}

// Motivo è MotivoConTetto della raccolta.
func (rc Raccolta) Motivo(motivo string) string {
	return MotivoConTetto(motivo, rc.Fuori, rc.ForseAltri)
}

// maxTesto è quanti byte di un valore ambiguo finiscono nel motivo.
const maxTesto = 80

// descrivi è la descrizione di un valore ambiguo nel motivo: il valore fra
// virgolette (o la sua forma) e il campo.
func descrivi(v Valore) string {
	d := v.Forma
	if d == "" {
		t := v.Testo
		if len(t) > maxTesto {
			t = strings.ToValidUTF8(t[:maxTesto], "") + "…"
		}
		d = fmt.Sprintf("%q", t)
	}
	if v.Campo != "" {
		d += " (" + v.Campo + ")"
	}
	return d
}
