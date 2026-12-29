package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type issueFinto struct {
	Number   int      `json:"number"`
	Title    string   `json:"title"`
	State    string   `json:"state"`
	Body     string   `json:"body"`
	HTMLURL  string   `json:"html_url"`
	Labels   []string `json:"-"`
	PR       bool     `json:"-"`
	Commenti []string `json:"-"`
}

func (i *issueFinto) json() map[string]any {
	var ls []any
	for _, l := range i.Labels {
		ls = append(ls, map[string]any{"name": l})
	}
	m := map[string]any{"number": i.Number, "title": i.Title, "state": i.State, "body": i.Body, "html_url": i.HTMLURL, "labels": ls}
	if i.PR {
		m["pull_request"] = map[string]any{"url": "x"}
	}
	return m
}

type githubFinto struct {
	mu        sync.Mutex
	issues    []*issueFinto
	scritture int
	ricerche  int
	rispondi  func(w http.ResponseWriter, r *http.Request) bool
}

func nuovoGitHub(t *testing.T) (*githubFinto, *httptest.Server) {
	g := &githubFinto{}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv
}

func (g *githubFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rispondi != nil && g.rispondi(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+tokenProva || r.Header.Get("X-GitHub-Api-Version") == "" || r.Header.Get("User-Agent") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"Bad credentials ` + r.Header.Get("Authorization") + `"}`))
		return
	}
	var corpo map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		json.Unmarshal(b, &corpo)
	}
	const repo = "/repos/acme/infra"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == repo+"/issues":
		g.ricerche++
		et := r.URL.Query().Get("labels")
		if r.URL.Query().Get("state") != "all" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		out := []any{}
		for _, is := range g.issues {
			if contiene(is.Labels, et) {
				out = append(out, is.json())
			}
		}
		json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodGet && r.URL.Path == "/search/issues":
		g.ricerche++
		q := r.URL.Query().Get("q")
		i := strings.Index(q, "checkmate:fingerprint=")
		if !strings.Contains(q, "repo:acme/infra") || i < 0 {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		fp := q[i+len("checkmate:fingerprint=") : i+len("checkmate:fingerprint=")+32]
		items := []any{}
		for _, is := range g.issues {
			// Ricerca a parole: basta un prefisso.
			if strings.Contains(is.Body, fp[:20]) {
				items = append(items, is.json())
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items})
	case r.Method == http.MethodPost && r.URL.Path == repo+"/issues":
		g.scritture++
		is := &issueFinto{Number: len(g.issues) + 1, Title: corpo["title"].(string), Body: corpo["body"].(string), State: "open"}
		is.HTMLURL = fmt.Sprintf("https://github.example.com/acme/infra/issues/%d", is.Number)
		for _, l := range corpo["labels"].([]any) {
			is.Labels = append(is.Labels, l.(string))
		}
		g.issues = append(g.issues, is)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(is.json())
	case strings.HasPrefix(r.URL.Path, repo+"/issues/"):
		resto := strings.TrimPrefix(r.URL.Path, repo+"/issues/")
		num, commento := strings.CutSuffix(resto, "/comments")
		n, _ := strconv.Atoi(num)
		if n < 1 || n > len(g.issues) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		is := g.issues[n-1]
		g.scritture++
		if commento {
			is.Commenti = append(is.Commenti, corpo["body"].(string))
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{}`))
			return
		}
		if ls, ok := corpo["labels"].([]any); ok {
			is.Labels = nil
			for _, l := range ls {
				is.Labels = append(is.Labels, l.(string))
			}
		}
		if s, ok := corpo["title"].(string); ok {
			is.Title = s
		}
		if s, ok := corpo["body"].(string); ok {
			is.Body = s
		}
		if s, ok := corpo["state"].(string); ok {
			is.State = s
		}
		json.NewEncoder(w).Encode(is.json())
	default:
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
