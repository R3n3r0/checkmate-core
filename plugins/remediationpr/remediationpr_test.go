package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/consegna"
)

func init() {
	consegna.AttesaBase = time.Millisecond
	consegna.AttesaMassima = 5 * time.Millisecond
	consegna.RetryAfterMassimo = 10 * time.Millisecond
}

const tokenProva = "github_pat_tokenDiProvaSegreto0123"

// --- fixture ---

const goModProva = `module example.com/shop

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.17.0 // indirect
	github.com/vecchio/major v1.4.0
)
`

const packageJSONProva = `{
  "name": "shop",
  "dependencies": {
    "lodash": "^4.17.15",
    "express": "~4.17.1",
    "left-pad": "latest"
  }
}
`

const requirementsProva = "Django==3.2.0\nrequests[socks] == 2.25.0  # http\n"

const pomProva = `<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>lib</artifactId>
      <version>${lib.version}</version>
    </dependency>
  </dependencies>
</project>
`

const deployProva = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: api
          securityContext:
            privileged: true   # da togliere
            allowPrivilegeEscalation: false
`

// githubFinto e' un repository in memoria con le API Git Data e contents
// che il nodo usa.
type githubFinto struct {
	mu       sync.Mutex
	file     map[string]string
	rami     map[string]bool
	commit   map[string]map[string]string // ramo -> percorso -> contenuto
	prs      []map[string]any
	scritte  int
	etichete [][]any
	rispondi func(w http.ResponseWriter, r *http.Request) bool
}

func nuovoGitHub(t *testing.T) (*githubFinto, *httptest.Server) {
	g := &githubFinto{
		file: map[string]string{"go.mod": goModProva, "package.json": packageJSONProva, "requirements.txt": requirementsProva, "pom.xml": pomProva, "k8s/deploy.yaml": deployProva},
		rami: map[string]bool{"main": true}, commit: map[string]map[string]string{},
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv
}

func sha(s string) string { return fmt.Sprintf("%040x", len(s)) }

func (g *githubFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rispondi != nil && g.rispondi(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+tokenProva {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var corpo map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		_ = json.Unmarshal(b, &corpo)
	}
	const repo = "/repos/acme/shop"
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == repo:
		json.NewEncoder(w).Encode(map[string]any{"default_branch": "main"})
	case r.Method == http.MethodGet && strings.HasPrefix(p, repo+"/contents/"):
		f := strings.TrimPrefix(p, repo+"/contents/")
		c, ok := g.file[f]
		if !ok || r.URL.Query().Get("ref") != "main" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"type": "file", "encoding": "base64", "size": len(c), "sha": sha(c),
			"content": base64.StdEncoding.EncodeToString([]byte(c))})
	case r.Method == http.MethodGet && strings.HasPrefix(p, repo+"/git/ref/heads/"):
		ramo := strings.TrimPrefix(p, repo+"/git/ref/heads/")
		if !g.rami[ramo] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"object": map[string]any{"sha": strings.Repeat("a", 40)}})
	case r.Method == http.MethodPost && p == repo+"/git/refs":
		g.scritte++
		ramo := strings.TrimPrefix(corpo["ref"].(string), "refs/heads/")
		g.rami[ramo] = true
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{}`))
	case r.Method == http.MethodPut && strings.HasPrefix(p, repo+"/contents/"):
		g.scritte++
		f := strings.TrimPrefix(p, repo+"/contents/")
		if corpo["sha"] != sha(g.file[f]) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		b, _ := base64.StdEncoding.DecodeString(corpo["content"].(string))
		ramo := corpo["branch"].(string)
		if g.commit[ramo] == nil {
			g.commit[ramo] = map[string]string{}
		}
		g.commit[ramo][f] = string(b)
		w.Write([]byte(`{}`))
	case r.Method == http.MethodPost && p == repo+"/pulls":
		g.scritte++
		g.prs = append(g.prs, corpo)
		n := len(g.prs)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"number": n, "html_url": fmt.Sprintf("https://github.example.com/acme/shop/pull/%d", n)})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/labels"):
		g.etichete = append(g.etichete, corpo["labels"].([]any))
		w.Write([]byte(`[]`))
	case r.Method == http.MethodDelete:
		g.scritte++
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
