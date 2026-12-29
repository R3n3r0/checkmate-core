package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unicode"

	"go-va-continous-scanner/plugins/netguard"
)

// ClientHTTP è il client verso l'endpoint LLM, per l'agente e per la prova
// della connessione:
//   - dialoga solo attraverso netguard (metadata cloud e link-local bloccati
//     sull'IP risolto, anche dopo un DNS rebinding; con
//     NETGUARD_BLOCK_PRIVATE anche loopback e reti private), senza proxy
//     d'ambiente;
//   - con un endpoint http, ogni connessione deve andare a loopback o a una
//     rete privata: un nome che si risolve in un IP pubblico viene fermato;
//   - non segue i redirect: l'header Authorization non deve finire altrove.
func ClientHTTP(baseURL string, timeout time.Duration) *http.Client {
	t := netguard.Transport()
	d := netguard.Dialer(30 * time.Second)
	if u, err := url.Parse(baseURL); err == nil && strings.EqualFold(u.Scheme, "http") {
		// Extra, non Control: il dialer di netguard imposta ControlContext, e
		// Go ignora Control quando ControlContext c'e'. Passando da Extra il
		// controllo viene davvero eseguito.
		d.Extra = soloPrivati
	}
	t.DialContext = d.DialContext
	return &http.Client{
		Transport: t,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("l'endpoint LLM ha risposto con un redirect: non viene seguito, correggi il base URL")
		},
	}
}

// soloPrivati è il Control del dialer per gli endpoint http: netguard e in
// più solo loopback o reti private.
func soloPrivati(network, address string, c syscall.RawConn) error {
	if err := netguard.Controlla(network, address, c); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !Privato(ip) {
		return fmt.Errorf("%w (endpoint http: ammesso solo verso loopback o reti private, non %s)", netguard.ErrBloccato, host)
	}
	return nil
}

// EsitoProva è la risposta di POST /api/settings/llm/test.
type EsitoProva struct {
	OK       bool   `json:"ok"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	// Models è quanti modelli elenca l'endpoint.
	Models int `json:"models"`
	// ModelFound dice se il modello è fra quelli elencati (nil se l'elenco
	// è vuoto e non lo si può dire).
	ModelFound *bool  `json:"model_found,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
	Warning    string `json:"warning,omitempty"`
}

// timeoutProva limita la prova della connessione.
const timeoutProva = 15 * time.Second

// Prova chiama GET {base_url}/models con la chiave: è la richiesta più
// piccola che verifica endpoint e chiave senza consumare token. Gli errori
// tornano ripuliti: senza la URL completa e senza la chiave.
func Prova(ctx context.Context, r Risolta) EsitoProva {
	return prova(ctx, r, ClientHTTP(r.BaseURL, timeoutProva))
}

func prova(ctx context.Context, r Risolta, client *http.Client) EsitoProva {
	out := EsitoProva{Endpoint: netguard.Oscura(r.BaseURL), Model: r.Model}
	inizio := time.Now()
	defer func() { out.LatencyMs = time.Since(inizio).Milliseconds() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.BaseURL+"/models", nil)
	if err != nil {
		out.Error = "base URL non valido"
		return out
	}
	req.Header.Set("Accept", "application/json")
	if r.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.APIKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		out.Error = ripulisci("connessione fallita: "+netguard.SenzaURL(err).Error(), r.APIKey)
		return out
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			msg += ": chiave API rifiutata dall'endpoint"
		case http.StatusNotFound:
			msg += ": /models non trovato, controlla il base URL (per OpenAI e la maggior parte dei compatibili finisce con /v1)"
		}
		if m := messaggioErrore(body); m != "" {
			msg += " (" + m + ")"
		}
		out.Error = ripulisci(msg, r.APIKey)
		return out
	}
	var lista struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &lista); err != nil {
		out.Error = "l'endpoint ha risposto, ma non come un'API OpenAI (GET /models non è JSON)"
		return out
	}
	out.OK = true
	out.Models = len(lista.Data)
	if out.Models > 0 && r.Model != "" {
		trovato := false
		for _, m := range lista.Data {
			if m.ID == r.Model {
				trovato = true
				break
			}
		}
		out.ModelFound = &trovato
		if !trovato {
			out.Warning = ripulisci(fmt.Sprintf("il modello %q non è fra i %d elencati dall'endpoint", r.Model, out.Models), r.APIKey)
		}
	}
	return out
}

// messaggioErrore estrae error.message (o error, se è una stringa) dal body
// di una risposta d'errore in stile OpenAI.
func messaggioErrore(body []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(e.Error, &s) == nil {
		return s
	}
	var o struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(e.Error, &o) == nil {
		return o.Message
	}
	return ""
}

// ripulisci toglie la chiave (se un endpoint la riportasse nell'errore) e i
// caratteri di controllo, e tronca.
func ripulisci(msg, key string) string {
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[redatto]")
	}
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	return msg
}
