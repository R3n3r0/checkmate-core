package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CatalogoVulnCheck scarica (o prende dalla cache) il backup di VulnCheck
// KEV: una richiesta autenticata a /v3/backup/vulncheck-kev ritorna la URL
// firmata (a tempo) di un archivio zip con il JSON del catalogo. Il token va
// solo all'API: la URL firmata e' su un altro host e si scarica senza
// header di autenticazione. Ne' la URL firmata ne' il token compaiono negli
// errori.
func CatalogoVulnCheck(ctx context.Context, ttl time.Duration, token string) (*catalogoKEV, string, error) {
	base, err := enrich.BaseURL(EnvURLVulnCheck, urlVulnCheck)
	if err != nil {
		return nil, "", err
	}
	return conCache("vulncheck\x00"+base, ttl, func() (*catalogoKEV, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v3/backup/vulncheck-kev", nil)
		if err != nil {
			return nil, fmt.Errorf("richiesta non costruibile")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "checkmate-vuln-priority-intel/"+versione)
		corpo, _, err := enrich.Leggi(enrich.Client(), req, maxIndiceVC)
		if err != nil {
			switch enrich.StatusDi(err) {
			case http.StatusUnauthorized, http.StatusForbidden:
				return nil, fmt.Errorf("VulnCheck ha rifiutato il token (%d): controlla vulncheck_token_env", enrich.StatusDi(err))
			case http.StatusTooManyRequests:
				return nil, fmt.Errorf("VulnCheck: limite di richieste raggiunto (429)")
			}
			return nil, fmt.Errorf("indice del backup VulnCheck KEV non scaricato: %v", err)
		}
		var indice struct {
			Dati []struct {
				Nome   string `json:"filename"`
				SHA256 string `json:"sha256"`
				URL    string `json:"url"`
			} `json:"data"`
		}
		if err := json.Unmarshal(corpo, &indice); err != nil || len(indice.Dati) == 0 {
			return nil, fmt.Errorf("indice del backup VulnCheck KEV non interpretabile")
		}
		b := indice.Dati[0]
		u, err := url.Parse(strings.TrimSpace(b.URL))
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && strings.HasPrefix(base, "http://"))) {
			return nil, fmt.Errorf("backup VulnCheck KEV con una URL non valida")
		}
		zreq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("richiesta non costruibile")
		}
		zreq.Header.Set("User-Agent", "checkmate-vuln-priority-intel/"+versione)
		archivio, _, err := enrich.Leggi(enrich.Client(), zreq, maxZipVC)
		if err != nil {
			return nil, fmt.Errorf("download del backup VulnCheck KEV fallito: %v", err)
		}
		if atteso := strings.ToLower(strings.TrimSpace(b.SHA256)); sha256Hex.MatchString(atteso) {
			somma := sha256.Sum256(archivio)
			if hex.EncodeToString(somma[:]) != atteso {
				return nil, fmt.Errorf("backup VulnCheck KEV con sha256 diverso da quello annunciato")
			}
		}
		return leggiBackupVulnCheck(archivio)
	})
}

// leggiBackupVulnCheck legge il JSON del catalogo dall'archivio zip, entro
// maxJSONVC byte espansi.
func leggiBackupVulnCheck(archivio []byte) (*catalogoKEV, error) {
	zr, err := zip.NewReader(bytes.NewReader(archivio), int64(len(archivio)))
	if err != nil {
		return nil, fmt.Errorf("backup VulnCheck KEV: archivio zip non valido")
	}
	var dati []byte
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".json") || f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("backup VulnCheck KEV: %s non leggibile", enrich.Tronca(f.Name, 60))
		}
		dati, err = io.ReadAll(io.LimitReader(rc, maxJSONVC+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("backup VulnCheck KEV: lettura fallita")
		}
		if len(dati) > maxJSONVC {
			return nil, fmt.Errorf("backup VulnCheck KEV oltre %d MiB espanso", maxJSONVC>>20)
		}
		break
	}
	if dati == nil {
		return nil, fmt.Errorf("backup VulnCheck KEV senza un file JSON")
	}
	var voci []struct {
		CVE          []string `json:"cve"`
		Ransomware   string   `json:"knownRansomwareCampaignUse"`
		DataAggiunta string   `json:"date_added"`
	}
	if err := json.Unmarshal(dati, &voci); err != nil {
		// Alcune versioni del backup hanno la lista sotto "data".
		var avvolto struct {
			Dati json.RawMessage `json:"data"`
		}
		if json.Unmarshal(dati, &avvolto) != nil || json.Unmarshal(avvolto.Dati, &voci) != nil {
			return nil, fmt.Errorf("backup VulnCheck KEV non interpretabile")
		}
	}
	if len(voci) == 0 || len(voci) > maxVociVC {
		return nil, fmt.Errorf("backup VulnCheck KEV con %d voci (attese 1-%d)", len(voci), maxVociVC)
	}
	c := &catalogoKEV{Voci: map[string]voceKEV{}, Letto: adesso()}
	for _, v := range voci {
		for i, id := range v.CVE {
			if i >= enrich.MaxCVEPerFinding {
				break
			}
			id = strings.ToUpper(strings.TrimSpace(id))
			if !enrich.RegexCVE.MatchString(id) {
				continue
			}
			vecchia := c.Voci[id]
			c.Voci[id] = voceKEV{
				Ransomware:   vecchia.Ransomware || strings.EqualFold(v.Ransomware, "Known"),
				DataAggiunta: enrich.Tronca(v.DataAggiunta, 40),
			}
		}
	}
	if len(c.Voci) == 0 {
		return nil, fmt.Errorf("backup VulnCheck KEV senza CVE valide")
	}
	return c, nil
}
