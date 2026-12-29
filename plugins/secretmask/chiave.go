package secretmask

import (
	"fmt"
	"strings"
)

// Chiave costruisce la key di un finding di segreto:
// <regola>/<parti...>/<impronta>. Le parti (un percorso, un host) sono
// validate: niente segreti dentro, niente caratteri di controllo, lunghezza
// massima. Una parte che contiene il segreto e' un errore, non una chiave.
func Chiave(regola, segreto string, parti ...string) (string, error) {
	if !regolaOK.MatchString(regola) {
		return "", fmt.Errorf("regola %q non valida (minuscole, cifre, . _ -)", tronca(regola, 40))
	}
	s := Normalizza(segreto)
	if s == "" {
		return "", fmt.Errorf("segreto vuoto per la regola %s", regola)
	}
	k := []string{regola}
	for _, p := range parti {
		p = strings.Trim(strings.TrimSpace(p), "/")
		if p == "" {
			continue
		}
		if len(p) > maxParte || strings.ContainsAny(p, "\r\n\t\x00") {
			return "", fmt.Errorf("parte della chiave non valida per la regola %s", regola)
		}
		if len(s) >= 8 && strings.Contains(p, s) {
			return "", fmt.Errorf("una parte della chiave contiene il segreto (regola %s)", regola)
		}
		k = append(k, p)
	}
	k = append(k, Impronta(s))
	out := strings.Join(k, "/")
	if len(out) > maxChiave {
		return "", fmt.Errorf("chiave oltre %d caratteri per la regola %s", maxChiave, regola)
	}
	return out, nil
}

// Evidenza ritorna i campi da mettere in evidence per un segreto: valore
// mascherato, impronta, ruleset e versione delle regole di mascheramento.
func Evidenza(r Ruleset, segreto string) map[string]any {
	return map[string]any{
		"masked":          Maschera(segreto),
		"hash":            Impronta(segreto),
		"ruleset":         r.Nome,
		"ruleset_version": r.Versione,
		"mask_version":    Versione,
	}
}
