package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// --- client OSV ---

type clientOSV struct {
	base string
	http *http.Client
}

func nuovoClient() (*clientOSV, error) {
	base := urlOSV
	if v := strings.TrimSpace(os.Getenv(EnvURLOSV)); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("%s non e' una URL http(s) valida", EnvURLOSV)
		}
		base = strings.TrimRight(v, "/")
	}
	return &clientOSV{base: base, http: netguard.Client(0)}, nil
}

func (c *clientOSV) chiama(ctx context.Context, metodo, percorso string, corpo []byte, limite int64, dest any) error {
	var r io.Reader
	if corpo != nil {
		r = bytes.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, c.base+percorso, r)
	if err != nil {
		return fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-osv-lookup/0.1")
	if corpo != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("status %d da OSV", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limite+1))
	if err != nil {
		return netguard.SenzaURL(err)
	}
	if int64(len(b)) > limite {
		return fmt.Errorf("risposta di OSV oltre %d MiB", limite>>20)
	}
	if err := json.Unmarshal(b, dest); err != nil {
		return fmt.Errorf("risposta di OSV non interpretabile: %v", err)
	}
	return nil
}

type rispostaBatch struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// Vuln e' la parte del formato OSV che serve.
type Vuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Modified string   `json:"modified"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
		DatabaseSpecific  map[string]any `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	References       []struct {
		URL string `json:"url"`
	} `json:"references"`
}

func (c *clientOSV) batch(ctx context.Context, pp []Pacchetto) (*rispostaBatch, error) {
	type q struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	qs := make([]q, len(pp))
	for i, p := range pp {
		qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version = p.Nome, p.Ecosistema, p.Versione
	}
	corpo, _ := json.Marshal(map[string]any{"queries": qs})
	var r rispostaBatch
	if err := c.chiama(ctx, http.MethodPost, "/v1/querybatch", corpo, maxRispostaBat, &r); err != nil {
		return nil, err
	}
	if len(r.Results) != len(pp) {
		return nil, fmt.Errorf("OSV ha risposto con %d risultati per %d pacchetti", len(r.Results), len(pp))
	}
	return &r, nil
}

func (c *clientOSV) vuln(ctx context.Context, id string) (*Vuln, error) {
	var v Vuln
	if err := c.chiama(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, maxRispostaVuln, &v); err != nil {
		return nil, err
	}
	return &v, nil
}
