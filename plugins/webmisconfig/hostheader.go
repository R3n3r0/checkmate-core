package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

const (
	keyHostHeader    = "host-header-injection"
	riferimentoHostH = "https://portswigger.net/web-security/host-header"
)

// vettoriHost sono gli header con cui si prova a far credere al server di
// essere servito da un altro host. X-Forwarded-Host e' quello che i reverse
// proxy passano al backend ed e' il vettore piu' comune del reset poisoning;
// gli altri coprono configurazioni meno diffuse. Nessuno modifica il server:
// sono GET con un header in piu'. Non si tocca l'header Host reale della
// connessione (servirebbe il supporto in httpcore): i deploy dietro proxy,
// cioe' la quasi totalita', si fidano comunque di X-Forwarded-Host.
var vettoriHost = []string{"X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "Forwarded"}

// hostHeader manda una GET alla base per ogni vettore, ciascuna con un host
// inventato e irripetibile, e guarda se quell'host torna dentro una URL della
// risposta (Location di un redirect, link assoluto, <base href>): e' il segnale
// che il server costruisce URL assolute — come il link di recupero password —
// fidandosi dell'host della richiesta. Al primo vettore che funziona si ferma:
// un solo finding per asset, meno richieste.
func (s *scanner) hostHeader(ctx context.Context, asset string) []Esito {
	dest := s.destinazione("", false)
	ultimo := Esito{Controllo: keyHostHeader, Stato: "ok"}
	for _, v := range vettoriHost {
		marker, err := markerHost()
		if err != nil {
			return []Esito{errore(keyHostHeader, err)}
		}
		valore := marker
		if v == "Forwarded" {
			valore = "host=" + marker
		}
		r, err := s.richiedi(ctx, http.MethodGet, dest, map[string]string{v: valore})
		if err != nil {
			return []Esito{errore(keyHostHeader, err)}
		}
		e := ValutaHostHeader(asset, v, marker, r)
		if e.Stato == "found" {
			return []Esito{e}
		}
		// Si tiene l'esito piu' informativo fra quelli senza finding.
		if ultimo.Stato == "ok" || e.Stato == "inconclusive" {
			ultimo = e
		}
	}
	return []Esito{ultimo}
}

// markerHost genera un host inventato e irripetibile sotto example.com (RFC
// 2606): un dominio riservato che non appartiene a nessuno e non puo' comparire
// per caso nella risposta, quindi se lo ritroviamo e' perche' il server ha
// riflesso il nostro header. Si usa example.com e non .invalid perche' qualche
// app valida il TLD e scarterebbe .invalid senza rifletterlo, nascondendo una
// fiducia cieca nell'host che invece c'e'.
func markerHost() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", errors.New("generazione del marcatore host fallita")
	}
	return "cm" + hex.EncodeToString(buf[:]) + ".example.com", nil
}

// ValutaHostHeader decide l'esito di una singola richiesta con host iniettato.
// Emette un finding solo se l'host torna in una posizione da URL: la sola eco
// nel corpo (es. una pagina d'errore che ristampa l'header) resta
// "inconclusive", per non gonfiare i risultati con segnali non sfruttabili.
func ValutaHostHeader(asset, vettore, marker string, r *Risposta) Esito {
	e := Esito{Controllo: keyHostHeader, Status: r.Status, Stato: "ok"}
	dove := hostRiflesso(marker, r)
	if dove == "" {
		if strings.Contains(r.testo(), marker) {
			e.Stato = "inconclusive"
			e.Nota = "host iniettato (" + vettore + ") riflesso nel corpo ma non in una URL: possibile eco in pagina, non sfruttabile da solo"
		}
		return e
	}
	ev := map[string]any{"status": r.Status, "header": vettore, "injected": marker, "reflected_in": dove}
	e.Stato = "found"
	e.Finding = nuovoFinding(asset, keyHostHeader, plugincontract.SeverityHigh,
		"Host header injection: host della richiesta riflesso in una URL",
		"Il server costruisce URL assolute fidandosi dell'host della richiesta: con l'header "+vettore+" gli abbiamo fatto emettere una URL verso un dominio inventato. Un attaccante puo' forgiare quell'header e far arrivare alla vittima link che puntano a un suo dominio — tipicamente il link di recupero password, con furto del token e takeover dell'account. Costruire le URL assolute da un host canonico fisso in configurazione, mai dall'header della richiesta.",
		ev, riferimentoHostH)
	return e
}

// hostRiflesso dice dove marker compare in una posizione da URL nella risposta:
// nell'header Location, oppure nel corpo come host di una URL assoluta o
// protocol-relative (https://marker, //marker, anche in <base href>). Torna la
// posizione trovata, o "" se il marker non e' in un contesto di URL.
func hostRiflesso(marker string, r *Risposta) string {
	if strings.Contains(r.Header.Get("Location"), marker) {
		return "location"
	}
	if strings.Contains(r.testo(), "//"+marker) {
		return "body-url"
	}
	return ""
}
