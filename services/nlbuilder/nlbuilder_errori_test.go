package nlbuilder

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/settings"
)

func TestBozzaErroriEndpoint(t *testing.T) {
	eco := func(w http.ResponseWriter, _ map[string]any) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"message":"chiave `+chiaveSegreta+` non valida"}}`)
	}
	ep := &endpoint{risposte: []func(http.ResponseWriter, map[string]any){eco}}
	_, err := costruttore(t, ep).Proponi(context.Background(), richiesta)
	if !errors.Is(err, ErrLLM) || strings.Contains(err.Error(), chiaveSegreta) || !strings.Contains(err.Error(), "401") {
		t.Fatalf("errore: %v", err)
	}

	troncata := func(w http.ResponseWriter, _ map[string]any) {
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"name\":"},"finish_reason":"length"}]}`)
	}
	ep = &endpoint{risposte: []func(http.ResponseWriter, map[string]any){troncata}}
	if _, err := costruttore(t, ep).Proponi(context.Background(), richiesta); err == nil || !strings.Contains(err.Error(), "troncata") {
		t.Fatalf("risposta troncata: %v", err)
	}

	b := costruttore(t, &endpoint{})
	b.LLM = func(context.Context) (settings.Risolta, error) {
		return settings.Risolta{}, errors.New("nessun modello LLM configurato")
	}
	if _, err := b.Proponi(context.Background(), richiesta); !errors.Is(err, ErrLLM) {
		t.Fatalf("senza modello: %v", err)
	}
}

func TestBozzaRichiestaNonValida(t *testing.T) {
	b := costruttore(t, &endpoint{})
	for _, p := range []string{"", "   ", "breve", strings.Repeat("a", MaxRichiesta+1), "\xff\xfe richiesta non utf8"} {
		if _, err := b.Proponi(context.Background(), p); !errors.Is(err, ErrRichiesta) {
			t.Errorf("%.20q: %v", p, err)
		}
	}
}

func TestBozzaOccupato(t *testing.T) {
	b := costruttore(t, &endpoint{})
	for i := 0; i < MaxInCorso; i++ {
		b.posti <- struct{}{}
	}
	if _, err := b.Proponi(context.Background(), richiesta); !errors.Is(err, ErrOccupato) {
		t.Fatalf("atteso ErrOccupato: %v", err)
	}
}

func TestControlliConfig(t *testing.T) {
	schema := json.RawMessage(`{"properties":{"base_url":{"default":"https://api.shodan.io"},"mode":{"enum":["fast"]}}}`)
	casi := []struct {
		cfg    string
		errore string
	}{
		{`{"targets":["acme.it","10.0.0.0/24"]}`, ""},
		{`{"targets":"acme.it, 10.0.0.9"}`, "10.0.0.9"},
		{`{"hosts":["*.acme.it"]}`, ""},
		{`{"url":"https://portale.acme.it/login"}`, ""},
		{`{"url":"https://altro.example/login"}`, "altro.example"},
		{`{"base_url":"https://api.shodan.io"}`, ""},
		{`{"to":["ciso@acme.it"]}`, ""},
		{`{"to":["ciso@esterno.example"]}`, "ciso@esterno.example"},
		{`{"field":"evidence.cves"}`, ""},
		{`{"api_key":"abc"}`, "api_key"},
		{`{"api_key":""}`, ""},
		{`{"api_key_env":"SHODAN_API_KEY"}`, ""},
		{`{"api_key_env":"sk-abc def"}`, "api_key_env"},
		{`{"note":"sk-AAAAAAAAAAAAAAAAAAAAAAAA"}`, "segreto"},
		{`{"headers":{"Authorization":"x"},"smtp":{"password":"p"}}`, "password"},
		{`{"server":"10.0.0.0/24"}`, ""},
		{`{"server":"192.168.1.0/24"}`, "192.168.1.0/24"},
		{`{"hosts":["acme.it.evil.example"]}`, "acme.it.evil.example"},
		{`{"hosts":["cme.it"]}`, "cme.it"},
		{`{"targets":["10.0.0.2"]}`, "10.0.0.2"},
	}
	for _, c := range casi {
		errs := controllaConfig(dto.NodeCreateDTO{Key: "n", Config: json.RawMessage(c.cfg)}, "Scansiona acme.it e la rete 10.0.0.0/24, report a ciso@acme.it", schema)
		got := strings.Join(errs, " | ")
		switch {
		case c.errore == "" && got != "":
			t.Errorf("%s: errori inattesi: %s", c.cfg, got)
		case c.errore != "" && !strings.Contains(got, c.errore):
			t.Errorf("%s: atteso errore su %q, avuto %q", c.cfg, c.errore, got)
		}
	}
}

func TestCatalogoCompatto(t *testing.T) {
	cat, ids := catalogo(registro(t).List())
	if len(cat) != 3 || len(ids) != 3 {
		t.Fatalf("catalogo: %v", ids)
	}
	for _, v := range cat {
		if v.ID == "subdomain-enum@subprocess" && !strings.Contains(v.Config["domain"], "obbligatorio") {
			t.Fatalf("campo obbligatorio non segnato: %v", v.Config)
		}
	}
}
