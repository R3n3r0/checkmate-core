package policy

import "slices"

// MaxBersagli è quanti bersagli si tengono in una Richiesta: un ingresso
// enorme non deve rendere enorme la decisione né il suo registro. È lo
// stesso tetto della raccolta (services/policy/nodo), così un nodo con
// qualche centinaio di host si verifica per intero; oltre, la richiesta è
// BersagliIncompleti.
const MaxBersagli = 1000

// MaxAmbigui è quanti valori ambigui si tengono in una Richiesta.
const MaxAmbigui = 20

// NormalizzaBersagli riduce gli host con NormalizzaHost, toglie i vuoti e
// i doppioni, li ordina e ne tiene al massimo MaxBersagli. L'ordine fisso
// rende uguali le richieste con gli stessi bersagli.
func NormalizzaBersagli(host []string) []string {
	out := make([]string, 0, len(host))
	for _, h := range host {
		if h = NormalizzaHost(h); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxBersagli {
		out = out[:MaxBersagli]
	}
	return slices.Clip(out)
}
