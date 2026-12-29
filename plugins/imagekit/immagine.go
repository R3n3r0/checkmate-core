package imagekit

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// --- immagine dal nodo a monte ---

// RisolviImmagine ritorna l'immagine della configurazione, o quella
// arrivata sulla porta (stringa, o il campo percorso di un oggetto).
func RisolviImmagine(immagine, percorso string, dati map[string]any, porta string) (string, error) {
	if s := strings.TrimSpace(immagine); s != "" {
		return s, nil
	}
	v, ok := xform.SoloValore(dati, porta)
	if !ok {
		return "", fmt.Errorf("immagine mancante: indicala in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(percorso); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", Tronca(p, 80))
		}
		v = got
	}
	s := strings.TrimSpace(xform.ToString(v))
	if s == "" {
		return "", fmt.Errorf("immagine vuota nel dato in ingresso")
	}
	return s, nil
}
