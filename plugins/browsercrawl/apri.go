package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

func (n *navBrowser) apri(ctx context.Context, u string) (*reso, error) {
	c := n.conn
	r := &reso{}
	ctx, cancel := context.WithTimeout(ctx, n.o.PerPagina+n.o.Attesa+10*time.Second)
	defer cancel()

	var bc struct {
		ID string `json:"browserContextId"`
	}
	raw, err := c.Chiama(ctx, "", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true})
	if err != nil || decodifica(raw, &bc) != nil || bc.ID == "" {
		return nil, fmt.Errorf("browser context non creato: %v", err)
	}
	defer func() {
		c2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = c.Chiama(c2, "", "Target.disposeBrowserContext", map[string]any{"browserContextId": bc.ID})
		cancel2()
	}()
	var tg struct {
		ID string `json:"targetId"`
	}
	raw, err = c.Chiama(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "browserContextId": bc.ID})
	if err != nil || decodifica(raw, &tg) != nil || tg.ID == "" {
		return nil, fmt.Errorf("scheda non creata: %v", err)
	}
	var att struct {
		Sessione string `json:"sessionId"`
	}
	raw, err = c.Chiama(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tg.ID, "flatten": true})
	if err != nil || decodifica(raw, &att) != nil || att.Sessione == "" {
		return nil, fmt.Errorf("sessione DevTools non aperta: %v", err)
	}
	p := &paginaCDP{sessione: att.Sessione, documenti: map[string]rispostaDoc{}, caricata: make(chan struct{})}
	cEventi, fermaEventi := context.WithCancel(ctx)
	fatto := make(chan struct{})
	go func() {
		n.gestisciEventi(cEventi, p)
		close(fatto)
	}()
	defer func() {
		fermaEventi()
		<-fatto
	}()

	s := att.Sessione
	preparazione := []struct {
		metodo string
		param  any
	}{
		{"Fetch.enable", map[string]any{"handleAuthRequests": true, "patterns": []map[string]any{{"urlPattern": "*", "requestStage": "Request"}}}},
		{"Network.enable", map[string]any{}},
		{"Page.enable", map[string]any{}},
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": n.o.Larghezza, "height": n.o.Altezza, "deviceScaleFactor": 1, "mobile": false}},
	}
	if !n.o.JS {
		preparazione = append(preparazione, struct {
			metodo string
			param  any
		}{"Emulation.setScriptExecutionDisabled", map[string]any{"value": true}})
	}
	if n.o.IgnoraTLS {
		preparazione = append(preparazione, struct {
			metodo string
			param  any
		}{"Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}})
	}
	for _, x := range preparazione {
		if _, err := c.Chiama(ctx, s, x.metodo, x.param); err != nil {
			return nil, fmt.Errorf("preparazione della pagina (%s): %v", x.metodo, err)
		}
	}
	// Sessione gia' autenticata consegnata dal cliente (login.go): i cookie,
	// tutti legati all'host di partenza, si installano nel browser context
	// prima di navigare. Un cookie rifiutato dal browser non ferma la pagina.
	if n.login != nil {
		for _, ck := range n.login.cookies {
			_, _ = c.Chiama(ctx, s, "Network.setCookie", map[string]any{
				"name": ck.Nome, "value": ck.Valore, "domain": ck.Dominio,
				"path": ck.Percorso, "secure": ck.Secure, "httpOnly": ck.HttpOnly,
				"url": n.o.Base.String(),
			})
		}
	}

	var nav struct {
		Frame  string `json:"frameId"`
		Errore string `json:"errorText"`
	}
	cNav, cancelNav := context.WithTimeout(ctx, n.o.PerPagina)
	defer cancelNav()
	raw, err = c.Chiama(cNav, s, "Page.navigate", map[string]any{"url": u})
	if err != nil {
		if cNav.Err() != nil {
			r.errore = fmt.Sprintf("la pagina non ha risposto entro %s", n.o.PerPagina)
		} else {
			r.errore = "navigazione fallita: " + tronca(err.Error(), 200)
		}
		n.riassumi(p, r)
		return r, nil
	}
	_ = decodifica(raw, &nav)
	if nav.Errore != "" {
		r.errore = tronca(nav.Errore, 120)
		n.riassumi(p, r)
		return r, nil
	}
	select {
	case <-p.caricata:
	case <-cNav.Done():
	}
	if n.o.Attesa > 0 {
		t := time.NewTimer(n.o.Attesa)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
	}
	p.mu.Lock()
	crash := p.crash
	if d, ok := p.documenti[nav.Frame]; ok {
		r.finale, r.status = d.url, d.status
	}
	p.mu.Unlock()
	if crash {
		r.errore = "il processo della pagina è terminato (memoria o CPU insufficienti?)"
		n.riassumi(p, r)
		return r, nil
	}

	var info struct {
		Info struct {
			Titolo string `json:"title"`
			URL    string `json:"url"`
		} `json:"targetInfo"`
	}
	if raw, err := c.Chiama(ctx, "", "Target.getTargetInfo", map[string]any{"targetId": tg.ID}); err == nil && decodifica(raw, &info) == nil {
		r.titolo = info.Info.Titolo
		if r.finale == "" {
			r.finale = info.Info.URL
		}
	}

	// L'HTML reso (dopo il JavaScript): document.documentElement.outerHTML.
	var ev struct {
		Risultato struct {
			Valore string `json:"value"`
		} `json:"result"`
	}
	raw, err = c.Chiama(ctx, s, "Runtime.evaluate", map[string]any{
		"expression": "document.documentElement.outerHTML", "returnByValue": true,
	})
	if err == nil && decodifica(raw, &ev) == nil && ev.Risultato.Valore != "" {
		h := []byte(ev.Risultato.Valore)
		if len(h) > maxCorpoPagina {
			h = h[:maxCorpoPagina]
		}
		r.html = h
	}
	n.riassumi(p, r)
	fmt.Fprintf(os.Stderr, "browser-crawl: pagina %s stato=%d richieste=%d bloccate=%d\n", sommaURL(u), r.status, r.richieste, r.bloccate)
	return r, nil
}

func (n *navBrowser) riassumi(p *paginaCDP, r *reso) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r.richieste, r.bloccate, r.authSito = p.richieste, p.bloccate, p.authSito
}

// headerConBypass ritorna gli header della richiesta nel formato CDP
// (lista {name,value}), con l'header di bypass aggiunto o sovrascritto. Gli
// header esistenti si conservano: continueRequest, se riceve headers, li
// sostituisce in blocco, quindi li si ripassa tutti.
func headerConBypass(esistenti map[string]string, nome, valore string) []map[string]any {
	out := make([]map[string]any, 0, len(esistenti)+1)
	for k, v := range esistenti {
		if strings.EqualFold(k, nome) {
			continue
		}
		out = append(out, map[string]any{"name": k, "value": v})
	}
	out = append(out, map[string]any{"name": nome, "value": valore})
	return out
}
