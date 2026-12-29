package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

func (httpcall) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	r, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}

	var corpo io.Reader
	contentType := ""
	if r.Corpo != "" {
		corpo = strings.NewReader(r.Corpo)
	} else if v, ok := xform.SoloValore(in.Data, "in"); ok && r.metodo != "GET" {
		b, err := json.Marshal(v)
		if err != nil {
			return plugincontract.Output{}, fmt.Errorf("dato in ingresso non serializzabile: %w", err)
		}
		corpo = strings.NewReader(string(b))
		contentType = "application/json"
	}

	reqCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	dest := *r.url
	if len(r.querySegreti) > 0 {
		q := dest.Query()
		for k, v := range r.querySegreti {
			q.Set(k, v)
		}
		dest.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(reqCtx, r.metodo, dest.String(), corpo)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("richiesta non valida: %s", r.oscura(netguard.SenzaURL(err).Error()))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range r.headerSegreti {
		req.Header.Set(k, v)
	}
	switch {
	case r.bearer != "":
		req.Header.Set("Authorization", "Bearer "+r.bearer)
	case r.basic != "":
		utente, pass, _ := strings.Cut(r.basic, ":")
		req.SetBasicAuth(utente, pass)
	}

	// Il timeout del client e' una seconda rete sotto quello del contesto: copre
	// anche la lettura del corpo, se un giorno la si spostasse fuori da reqCtx.
	client := netguard.Client(r.timeout)
	if r.haSegreti() {
		// Un redirect porterebbe header e query con il segreto a un'altra
		// URL, che il legame all'host non ha mai approvato.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("chiamata a %s fallita: %w", netguard.Oscura(r.URL), erroreOscurato{r.oscura(netguard.SenzaURL(err).Error()), err})
	}
	defer resp.Body.Close()

	// Si legge un byte oltre il tetto per distinguere "esattamente 4 MiB" da
	// "di piu'": una risposta troncata in silenzio arriverebbe a valle come un
	// JSON rotto, o peggio come dati parziali creduti completi.
	grezzo, err := io.ReadAll(io.LimitReader(resp.Body, maxRisposta+1))
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("lettura risposta: %s", r.oscura(netguard.SenzaURL(err).Error()))
	}
	if len(grezzo) > maxRisposta {
		return plugincontract.Output{}, fmt.Errorf("risposta di %s oltre il limite di %d MiB", netguard.Oscura(r.URL), maxRisposta>>20)
	}
	if r.haSegreti() && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return plugincontract.Output{}, fmt.Errorf("%s ha risposto %d: redirect non seguito, con un segreto la URL deve essere quella finale", netguard.Oscura(r.URL), resp.StatusCode)
	}
	// Un servizio che rimanda indietro il token (un echo, un errore
	// verboso) non deve farlo arrivare nello storico dei run.
	if r.haSegreti() {
		grezzo = []byte(r.oscura(string(grezzo)))
	}

	if r.ErroreSuStatus && resp.StatusCode >= 400 {
		return plugincontract.Output{}, fmt.Errorf("%s ha risposto %d: %s",
			netguard.Oscura(r.URL), resp.StatusCode, tronca(strings.TrimSpace(string(grezzo)), maxCorpoInErrore))
	}

	// Se la risposta e' JSON la si consegna strutturata, cosi' i nodi a valle
	// possono pescarne i campi con extract senza doverla riconvertire.
	var contenuto any = string(grezzo)
	var decodificato any
	if err := json.Unmarshal(grezzo, &decodificato); err == nil {
		contenuto = decodificato
	}

	render, _ := json.Marshal(map[string]any{"status": resp.StatusCode, "corpo": contenuto})
	return plugincontract.Output{
		Data:   map[string]any{"out": contenuto, "status": resp.StatusCode},
		Render: render,
	}, nil
}

// erroreOscurato e' un errore di trasporto con il testo ripulito, che
// conserva la causa per errors.Is (netguard.ErrBloccato).
type erroreOscurato struct {
	msg   string
	causa error
}

func (e erroreOscurato) Error() string { return e.msg }
func (e erroreOscurato) Unwrap() error { return e.causa }

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
