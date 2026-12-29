package eol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
	"io"
	"net/http"
	"strings"
	"time"
)

// client segue i redirect solo sullo stesso host e sotto /api/v1/products/:
// e' cosi' che la fonte risolve gli alias.
func client() *http.Client {
	hc := netguard.Client(0)
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirect {
			return errors.New("troppi redirect")
		}
		if req.URL.Host != via[0].URL.Host || !strings.HasPrefix(req.URL.Path, prefissoPath) {
			return errors.New("redirect fuori dalla API dei prodotti rifiutato")
		}
		return nil
	}
	return hc
}

// grezzo e' la risposta di /api/v1/products/<slug>.
type grezzo struct {
	Risultato struct {
		Nome      string   `json:"name"`
		Etichetta string   `json:"label"`
		Alias     []string `json:"aliases"`
		Rilasci   []struct {
			Nome      string `json:"name"`
			Etichetta string `json:"label"`
			Rilascio  string `json:"releaseDate"`
			LTS       bool   `json:"isLts"`
			Scaduto   bool   `json:"isEol"`
			Fine      string `json:"eolFrom"`
			Estesa    string `json:"eoesFrom"`
			Mantenuto bool   `json:"isMaintained"`
			Ultima    *struct {
				Nome string `json:"name"`
			} `json:"latest"`
		} `json:"releases"`
	} `json:"result"`
}

func scarica(ctx context.Context, base, slug string) (*Prodotto, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/products/"+slug, nil)
	if err != nil {
		return nil, errors.New("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client().Do(req)
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrSconosciuto
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo+1))
	if err != nil {
		return nil, netguard.SenzaURL(err)
	}
	if len(corpo) > maxCorpo {
		return nil, fmt.Errorf("risposta oltre %d KiB", maxCorpo>>10)
	}
	p, err := Interpreta(corpo)
	if err != nil {
		return nil, err
	}
	p.Letto = adesso()
	return p, nil
}

// Interpreta decodifica la risposta della API v1 per un prodotto.
func Interpreta(corpo []byte) (*Prodotto, error) {
	var g grezzo
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, errors.New("risposta di endoflife.date non interpretabile")
	}
	r := g.Risultato
	nome := strings.ToLower(strings.TrimSpace(r.Nome))
	if !RegexSlug.MatchString(nome) {
		return nil, errors.New("risposta di endoflife.date senza un nome di prodotto valido")
	}
	if len(r.Rilasci) > maxCicli {
		return nil, fmt.Errorf("prodotto con %d cicli, oltre il massimo di %d", len(r.Rilasci), maxCicli)
	}
	p := &Prodotto{Slug: nome, Etichetta: pulisci(r.Etichetta), Cicli: []Ciclo{}}
	for _, a := range r.Alias {
		if a = strings.ToLower(strings.TrimSpace(a)); RegexSlug.MatchString(a) && len(p.Alias) < 20 {
			p.Alias = append(p.Alias, a)
		}
	}
	for _, x := range r.Rilasci {
		n := pulisci(x.Nome)
		if n == "" {
			continue
		}
		c := Ciclo{
			Nome: n, Etichetta: pulisci(x.Etichetta), Rilascio: data(x.Rilascio),
			FineSupporto: data(x.Fine), Scaduto: x.Scaduto, FineEstesa: data(x.Estesa),
			LTS: x.LTS, Mantenuto: x.Mantenuto,
		}
		if x.Ultima != nil {
			c.Ultima = pulisci(x.Ultima.Nome)
		}
		p.Cicli = append(p.Cicli, c)
	}
	return p, nil
}

// pulisci toglie i caratteri di controllo e tronca: i campi finiscono in
// title ed evidence.
func pulisci(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	return enrich.Tronca(s, maxCampo)
}

// data accetta solo AAAA-MM-GG.
func data(s string) string {
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return ""
	}
	return s
}
