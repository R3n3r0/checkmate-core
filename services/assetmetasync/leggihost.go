package assetmetasync

import (
	"context"

	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findings"
)

// lettura è una riga in ingresso con l'host che ne è stato estratto.
type lettura struct {
	host string
	riga map[string]any
}

// leggiHost è la prima passata: estrae l'host di ogni riga, scarta quelle
// senza host valido e raccoglie la lista degli host distinti da leggere.
func leggiHost(ctx context.Context, imp impostazioni, righe []any) ([]lettura, []scarto, []string, error) {
	var scarti []scarto
	letture := make([]lettura, 0, len(righe))
	for i, r := range righe {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		m, ok := r.(map[string]any)
		if !ok {
			scarti = append(scarti, scarto{riga: i + 1, motivo: "la riga non è un oggetto"})
			letture = append(letture, lettura{})
			continue
		}
		grezzoHost := ""
		for _, p := range imp.host {
			if v, ok := testo(valore(m, p)); ok && v != "" {
				grezzoHost = v
				break
			}
		}
		h := findings.HostOf(grezzoHost)
		switch {
		case grezzoHost == "":
			scarti = append(scarti, scarto{riga: i + 1, motivo: "host mancante"})
		case h == "" || len(h) > assets.MaxHostLength:
			scarti = append(scarti, scarto{riga: i + 1, host: troncato(grezzoHost, 80), motivo: "non è un host (IP, rete CIDR, nome DNS o URL)"})
			h = ""
		}
		letture = append(letture, lettura{host: h, riga: m})
	}
	var hosts []string
	visti := map[string]bool{}
	for _, l := range letture {
		if l.host != "" && !visti[l.host] {
			visti[l.host] = true
			hosts = append(hosts, l.host)
		}
	}
	return letture, scarti, hosts, nil
}
