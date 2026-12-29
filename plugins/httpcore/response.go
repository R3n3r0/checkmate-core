package httpcore

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// maxBodyDefault e' quanto di una risposta si legge se Request.MaxBody non e'
// impostato.
const maxBodyDefault = 1 << 20

// Request e' la richiesta logica passata a Fetch.
type Request struct {
	Method string      // default GET.
	URL    string      // gia' normalizzata (FetchPagina la normalizza).
	Header http.Header // header aggiuntivi; User-Agent/Accept hanno un default.
	Body   []byte      // corpo della richiesta (POST/PUT).
	Accept string      // valore dell'header Accept; default "*/*".
	// MaxBody e' il tetto ai byte di corpo letti (0 = maxBodyDefault). Si
	// legge un byte in piu' per distinguere il troncamento.
	MaxBody int64
	// AcceptType, se impostato, decide dal media type se leggere il corpo: un
	// false salta la lettura (es. un binario che non interessa).
	AcceptType func(mediaType string) bool
	// TolleraTroncamento: se true, un corpo chiuso a meta' dal server
	// (ErrUnexpectedEOF) non e' un errore, si tiene la parte letta. Serve a chi
	// lavora anche su contenuto parziale (es. il fingerprint su HTML troncato).
	TolleraTroncamento bool
}

// Response e' cio' che di una risposta serve ai controlli.
type Response struct {
	Status   int
	Header   http.Header
	Type     string // media type (senza parametri), minuscolo.
	Body     []byte // al massimo MaxBody byte; vuoto per HEAD o corpo saltato.
	Troncata bool   // il corpo superava MaxBody ed e' stato tagliato.
	Byte     int64  // byte di corpo effettivamente trattenuti.
	// Lunghezza e' il Content-Length dichiarato dal server, -1 se assente o
	// sconosciuto (es. chunked). Utile ai controlli che non scaricano il corpo
	// (HEAD su risorse grandi) ma vogliono sapere quanto pesa.
	Lunghezza int64
	Finale    *url.URL
	Hops      []*url.URL // URL dei redirect seguiti, in ordine.
	Cookie    []string   // valori Set-Cookie.
	Rallenta  bool       // il server ha risposto 429/503.
}

// leggiRisposta costruisce la Response leggendo header e corpo. Riconosce
// 429/503 e li segnala come Rallenta + ErrRallenta.
func leggiRisposta(resp *http.Response, req Request) (*Response, error) {
	r := &Response{
		Status:    resp.StatusCode,
		Header:    resp.Header,
		Type:      mediaType(resp.Header.Get("Content-Type")),
		Lunghezza: resp.ContentLength,
		Cookie:    resp.Header.Values("Set-Cookie"),
	}
	if resp.Request != nil {
		r.Finale = resp.Request.URL
	}
	leggibile := req.Method != http.MethodHead
	if leggibile && req.AcceptType != nil {
		leggibile = req.AcceptType(r.Type)
	}
	if leggibile {
		corpo, troncata, n, err := leggiCorpo(resp.Body, req.MaxBody, req.TolleraTroncamento)
		if err != nil {
			return nil, err
		}
		r.Body, r.Troncata, r.Byte = corpo, troncata, n
	} else {
		// Si scarta comunque il corpo per poter riusare la connessione.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDefault))
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		r.Rallenta = true
		return r, ErrRallenta
	}
	return r, nil
}

// leggiCorpo legge al massimo maxBody byte, piu' uno per capire se c'era altro
// (Troncata). Byte e' quanto resta dopo l'eventuale taglio. Con tolleraEOF un
// corpo chiuso a meta' dal server (ErrUnexpectedEOF) non e' un errore: si
// ritorna la parte letta.
func leggiCorpo(body io.Reader, maxBody int64, tolleraEOF bool) ([]byte, bool, int64, error) {
	if maxBody <= 0 {
		maxBody = maxBodyDefault
	}
	dati, err := io.ReadAll(io.LimitReader(body, maxBody+1))
	if err != nil && !(tolleraEOF && errors.Is(err, io.ErrUnexpectedEOF)) {
		return nil, false, 0, fmt.Errorf("lettura della risposta fallita: %s", Pulisci(err))
	}
	troncata := int64(len(dati)) > maxBody
	if troncata {
		dati = dati[:maxBody]
	}
	return dati, troncata, int64(len(dati)), nil
}

// mediaType estrae il media type (senza parametri) da un Content-Type.
func mediaType(ct string) string {
	ct = strings.TrimSpace(ct)
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	}
	return strings.ToLower(mt)
}
