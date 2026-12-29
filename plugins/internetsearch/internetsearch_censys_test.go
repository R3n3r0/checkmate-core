package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
)

// censysFinto: due pagine con il token, poi fine. Verifica token e
// organizzazione.
type censysFinto struct {
	mu     sync.Mutex
	pagine int
	corpi  []map[string]any
}

func (c *censysFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v3/global/search/query" || r.Method != http.MethodPost {
		w.WriteHeader(404)
		return
	}
	if r.Header.Get("Authorization") != "Bearer censys-token-segreto" || r.Header.Get("X-Organization-ID") != "org-1234" {
		w.WriteHeader(401)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var corpo map[string]any
	json.Unmarshal(b, &corpo)
	c.mu.Lock()
	c.pagine++
	c.corpi = append(c.corpi, corpo)
	c.mu.Unlock()
	switch corpo["page_token"] {
	case nil:
		w.Write([]byte(`{"result":{"total_hits":3,"next_page_token":"tok2","hits":[
		 {"host_v1":{"resource":{"ip":"198.51.100.7","dns":{"names":["mail.example.com"]},"services":[{"port":25,"protocol":"SMTP","transport_protocol":"tcp"}],"autonomous_system":{"name":"EXAMPLE-AS"}}}},
		 {"web_property_v1":{"resource":{"hostname":"shop.example.com","port":443}}}]}}`))
	case "tok2":
		w.Write([]byte(`{"result":{"total_hits":3,"next_page_token":"","hits":[{"web_property_v1":{"resource":{"hostname":"198.51.100.8","port":8443}}}]}}`))
	default:
		w.WriteHeader(400)
	}
}

func TestCensys(t *testing.T) {
	c := &censysFinto{}
	prepara(t, c, EnvURLCensys)
	t.Setenv("CENSYS_TEST_TOKEN", "censys-token-segreto")
	t.Setenv("CENSYS_TEST_ORG", "org-1234")
	cfg := map[string]any{"provider": "censys", "queries": []string{"host.dns.names: example.com"}, "api_key_env": "CENSYS_TEST_TOKEN", "org_id_env": "CENSYS_TEST_ORG", "max_credits": 5}
	out, err := esegui(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cand := out.Data[portaCandidati].([]any)
	if fmt.Sprint(cand) != "[mail.example.com shop.example.com 198.51.100.7 198.51.100.8]" {
		t.Fatalf("candidati %v", cand)
	}
	if sm := out.Data["summary"].(map[string]any); sm["credits_spent"] != 2 || sm["truncated"] != false {
		t.Fatalf("sommario %+v", sm)
	}
	if c.corpi[0]["query"] != "host.dns.names: example.com" || c.corpi[0]["page_size"] != float64(100) {
		t.Fatalf("corpo %v", c.corpi[0])
	}

	// Con un credito si legge solo la prima pagina.
	c.pagine = 0
	cfg["max_credits"] = 1
	out, err = esegui(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.pagine != 1 || out.Data["summary"].(map[string]any)["truncated"] != true {
		t.Fatalf("pagine %d, sommario %+v", c.pagine, out.Data["summary"])
	}
	if parz := out.Data[portaCandidati].(map[string]any); parz["partial"] != true || len(parz["values"].([]any)) != 3 {
		t.Fatal("la prima pagina va comunque emessa, marcata parziale")
	}
}
