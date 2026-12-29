package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// voceCrtSh e' una riga della risposta JSON di crt.sh.
type voceCrtSh struct {
	ID        int64  `json:"id"`
	Issuer    string `json:"issuer_name"`
	Common    string `json:"common_name"`
	NameValue string `json:"name_value"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// Sottodominio e' un nome trovato.
type Sottodominio struct {
	Nome        string
	Certificati int
	PrimoVisto  string // not_before piu' vecchio
	UltimaScad  string // not_after piu' recente
	Emittente   string // del certificato con la scadenza piu' recente
	Risolto     *bool
	Indirizzi   []string
}

var errTroncato = errors.New("risposta troncata")

// lettoreLimitato fallisce con errTroncato oltre n byte, cosi' il decoder si
// ferma ma cio' che ha gia' letto resta valido.
type lettoreLimitato struct {
	r io.Reader
	n int64
}

func (l *lettoreLimitato) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errTroncato
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	k, err := l.r.Read(p)
	l.n -= int64(k)
	return k, err
}

// interroga chiede a crt.sh i certificati di %.dominio e ne legge le voci una
// alla volta, senza tenere in memoria l'intero JSON.
func interroga(ctx context.Context, dominio string, escludiScaduti bool, visita func(voceCrtSh)) (troncato bool, err error) {
	base := urlCrtSh
	if v := strings.TrimSpace(os.Getenv(EnvURLCrtSh)); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return false, fmt.Errorf("%s non e' una URL http(s) valida", EnvURLCrtSh)
		}
		base = v
	}
	q := "q=" + url.QueryEscape("%."+dominio) + "&output=json"
	if escludiScaduti {
		q += "&exclude=expired"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q, nil)
	if err != nil {
		return false, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-subdomain-enum/0.1")
	resp, err := netguard.Client(0).Do(req)
	if err != nil {
		return false, fmt.Errorf("crt.sh non raggiungibile: %w", netguard.SenzaURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("crt.sh ha risposto con status %d (e' spesso sovraccarico: riprova piu' tardi)", resp.StatusCode)
	}

	dec := json.NewDecoder(&lettoreLimitato{r: resp.Body, n: maxRispostaCrtSh})
	tok, err := dec.Token()
	if err != nil {
		return false, fmt.Errorf("risposta di crt.sh non interpretabile: %v", netguard.SenzaURL(err))
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return false, fmt.Errorf("risposta di crt.sh inattesa: attesa una lista")
	}
	for dec.More() {
		var v voceCrtSh
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, errTroncato) {
				return true, nil
			}
			return false, fmt.Errorf("risposta di crt.sh non interpretabile: %v", netguard.SenzaURL(err))
		}
		visita(v)
	}
	return false, nil
}
