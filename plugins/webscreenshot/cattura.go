package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"
)

// fotografa apre la URL in un browser context nuovo e ne cattura
// l'immagine. Un errore della pagina finisce in esito.errore; l'errore
// ritornato e' del browser, e ferma il nodo.
func fotografa(ctx context.Context, c *cdp, o opzioni, u, utente, token string) (*esito, error) {
	e := &esito{url: u}
	ctx, cancel := context.WithTimeout(ctx, o.perPagina+o.attesa+10*time.Second)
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
	p := &pagina{sessione: att.Sessione, documenti: map[string]rispostaDoc{}, caricata: make(chan struct{})}
	cEventi, fermaEventi := context.WithCancel(ctx)
	fatto := make(chan struct{})
	go func() {
		gestisciEventi(cEventi, c, p, o, utente, token)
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
		// Ogni richiesta della pagina passa da qui (requestPaused), e con
		// handleAuthRequests anche le richieste di autenticazione.
		{"Fetch.enable", map[string]any{"handleAuthRequests": true, "patterns": []map[string]any{{"urlPattern": "*", "requestStage": "Request"}}}},
		{"Network.enable", map[string]any{}},
		{"Page.enable", map[string]any{}},
		{"Emulation.setDeviceMetricsOverride", map[string]any{"width": o.larghezza, "height": o.altezza, "deviceScaleFactor": 1, "mobile": false}},
	}
	if !o.js {
		preparazione = append(preparazione, struct {
			metodo string
			param  any
		}{"Emulation.setScriptExecutionDisabled", map[string]any{"value": true}})
	}
	if o.ignoraTLS {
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

	var nav struct {
		Frame  string `json:"frameId"`
		Errore string `json:"errorText"`
	}
	cNav, cancelNav := context.WithTimeout(ctx, o.perPagina)
	defer cancelNav()
	raw, err = c.Chiama(cNav, s, "Page.navigate", map[string]any{"url": u})
	if err != nil {
		if cNav.Err() != nil {
			e.errore = fmt.Sprintf("la pagina non ha risposto entro %s", o.perPagina)
		} else {
			e.errore = "navigazione fallita: " + tronca(err.Error(), 200)
		}
		chiudiScheda(c, tg.ID)
		riassumi(p, e, o)
		return e, nil
	}
	_ = decodifica(raw, &nav)
	if nav.Errore != "" {
		e.errore = spiegaErrore(tronca(nav.Errore, 100))
		chiudiScheda(c, tg.ID)
		riassumi(p, e, o)
		return e, nil
	}
	select {
	case <-p.caricata:
	case <-cNav.Done():
		e.avvisi = append(e.avvisi, "caricamento non finito entro page_timeout_ms: immagine della pagina com'era")
	}
	if o.attesa > 0 {
		t := time.NewTimer(o.attesa)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
	}
	p.mu.Lock()
	crash := p.crash
	if d, ok := p.documenti[nav.Frame]; ok {
		e.finale, e.status = d.url, d.status
	}
	p.mu.Unlock()
	if crash {
		e.errore = "il processo della pagina è terminato (memoria o CPU insufficienti?)"
		chiudiScheda(c, tg.ID)
		riassumi(p, e, o)
		return e, nil
	}

	var info struct {
		Info struct {
			Titolo string `json:"title"`
			URL    string `json:"url"`
		} `json:"targetInfo"`
	}
	if raw, err := c.Chiama(ctx, "", "Target.getTargetInfo", map[string]any{"targetId": tg.ID}); err == nil && decodifica(raw, &info) == nil {
		e.titolo = tronca(info.Info.Titolo, maxTitolo)
		if e.finale == "" {
			e.finale = info.Info.URL
		}
	}
	if f, err := NormalizzaURL(e.finale); err == nil {
		e.finale = f
	} else {
		e.finale = ""
	}

	param := map[string]any{"format": o.formato, "fromSurface": true}
	if o.formato == "jpeg" {
		param["quality"] = o.qualita
	}
	if o.intera {
		var m struct {
			Contenuto struct {
				Larghezza float64 `json:"width"`
				Altezza   float64 `json:"height"`
			} `json:"cssContentSize"`
		}
		if raw, err := c.Chiama(ctx, s, "Page.getLayoutMetrics", nil); err == nil && decodifica(raw, &m) == nil && m.Contenuto.Altezza > 0 {
			h := min(m.Contenuto.Altezza, maxAltezzaPagina)
			if m.Contenuto.Altezza > maxAltezzaPagina {
				e.avvisi = append(e.avvisi, fmt.Sprintf("pagina alta %.0f px: tagliata a %d", m.Contenuto.Altezza, maxAltezzaPagina))
			}
			param["captureBeyondViewport"] = true
			param["clip"] = map[string]any{"x": 0, "y": 0, "width": float64(o.larghezza), "height": h, "scale": 1}
		}
	}
	var foto struct {
		Dati string `json:"data"`
	}
	raw, err = c.Chiama(ctx, s, "Page.captureScreenshot", param)
	if err != nil || decodifica(raw, &foto) != nil {
		e.errore = "screenshot non catturato"
		if err != nil {
			e.errore += ": " + tronca(err.Error(), 150)
		}
	} else if img, err := base64.StdEncoding.DecodeString(foto.Dati); err != nil || !immagineValida(img, o.formato) {
		e.errore = "screenshot non valido"
	} else if len(img) > maxImmagine {
		e.errore = fmt.Sprintf("immagine di %d KiB oltre il tetto di %d KiB: riduci altezza o qualità", len(img)>>10, maxImmagine>>10)
	} else {
		e.immagine = img
	}
	chiudiScheda(c, tg.ID)
	riassumi(p, e, o)
	return e, nil
}
