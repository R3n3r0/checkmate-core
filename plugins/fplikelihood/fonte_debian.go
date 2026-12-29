package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/netguard"
	"io"
	"net/http"
)

// --- Debian ---------------------------------------------------------------

// codenameDebian collega i nomi del tracker ai numeri di release. Le
// release fuori da questa tabella (sid, experimental) si ignorano: non sono
// quello che gira in produzione.
var codenameDebian = map[string]string{
	"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

type rilascioDebian struct {
	Stato   string `json:"status"`
	Fix     string `json:"fixed_version"`
	Urgenza string `json:"urgency"`
}

type voceDebian struct {
	Rilasci map[string]rilascioDebian `json:"releases"`
}

// contatore fallisce la lettura oltre max byte.
type contatore struct {
	r   io.Reader
	n   int64
	max int64
}

var errOltre = errors.New("bundle oltre il limite")

func (c *contatore) Read(p []byte) (int, error) {
	if c.n > c.max {
		return 0, errOltre
	}
	if resto := c.max + 1 - c.n; int64(len(p)) > resto {
		p = p[:resto]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Debian scarica il bundle del tracker e ne estrae le CVE richieste. Il
// bundle si legge una volta per tutte le CVE che mancano dalla cache.
func (c *Client) Debian(ctx context.Context, base string, cves []string) (map[string]DatiCVE, error) {
	resp, err := c.apri(ctx, base)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return LeggiBundleDebian(&contatore{r: resp.Body, max: maxBundleDebian}, cves)
}

// LeggiBundleDebian legge il JSON del tracker ({pacchetto: {CVE: voce}}) in
// streaming e tiene solo le CVE richieste. Le CVE che non compaiono hanno
// Trovata false.
func LeggiBundleDebian(r io.Reader, cves []string) (map[string]DatiCVE, error) {
	volute := map[string]bool{}
	for _, c := range cves {
		volute[c] = true
	}
	ora := adesso().Unix()
	out := map[string]DatiCVE{}
	for _, c := range cves {
		out[c] = DatiCVE{Letto: ora}
	}
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("bundle del tracker non riconosciuto")
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, erroreBundle(err)
		}
		pacchetto, _ := t.(string)
		var voci map[string]json.RawMessage
		if err := dec.Decode(&voci); err != nil {
			return nil, erroreBundle(err)
		}
		if pacchetto == "" || len(pacchetto) > maxCampoFonte {
			continue
		}
		for cve, raw := range voci {
			if !volute[cve] {
				continue
			}
			var v voceDebian
			if json.Unmarshal(raw, &v) != nil {
				continue
			}
			d := out[cve]
			d.Trovata = true
			if d.Pacchetti == nil {
				d.Pacchetti = map[string]map[string]StatoPacchetto{}
			}
			if len(d.Pacchetti) >= maxPacchettiCVE {
				out[cve] = d
				continue
			}
			rel := map[string]StatoPacchetto{}
			for nome, r := range v.Rilasci {
				num, ok := codenameDebian[nome]
				if !ok {
					continue
				}
				rel[num] = statoDebian(r)
			}
			d.Pacchetti[pacchetto] = rel
			out[cve] = d
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, erroreBundle(err)
	}
	return out, nil
}

func erroreBundle(err error) error {
	if errors.Is(err, errOltre) {
		return fmt.Errorf("bundle del tracker oltre %d MiB", maxBundleDebian>>20)
	}
	return fmt.Errorf("bundle del tracker non leggibile: %w", netguard.SenzaURL(err))
}

// statoDebian traduce una voce del tracker. fixed_version "0" vuol dire che
// la versione della release non e' mai stata vulnerabile.
func statoDebian(r rilascioDebian) StatoPacchetto {
	s := StatoPacchetto{Nota: tronca(r.Urgenza, 40)}
	if s.Nota == "not yet assigned" {
		s.Nota = ""
	}
	switch r.Stato {
	case "resolved":
		switch {
		case r.Fix == "0":
			s.Stato = statoNonAffetto
		case r.Fix != "" && len(r.Fix) <= maxCampoFonte:
			s.Stato, s.Fix = statoCorretto, []string{r.Fix}
		default:
			s.Stato = statoIndefinito
		}
	case "open":
		s.Stato = statoAperto
	default:
		s.Stato = statoIndefinito
	}
	return s
}
