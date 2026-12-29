package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// gitlabFinto copre il giro su GitLab: commit con start_branch e merge
// request in bozza.
func TestGitLab(t *testing.T) {
	ambiente(t)
	t.Setenv(EnvRepoAmmessi, "gruppo/infra")
	var mu sync.Mutex
	rami := map[string]bool{"main": true}
	var mr []map[string]any
	var commit []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("PRIVATE-TOKEN") != tokenProva {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var corpo map[string]any
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &corpo)
		}
		p := r.URL.EscapedPath()
		const prj = "/projects/gruppo%2Finfra"
		switch {
		case r.Method == http.MethodGet && p == prj:
			w.Write([]byte(`{"default_branch":"main"}`))
		case r.Method == http.MethodGet && p == prj+"/repository/files/k8s%2Fdeploy.yaml":
			json.NewEncoder(w).Encode(map[string]any{"encoding": "base64", "size": len(deployProva), "last_commit_id": "c0ffee",
				"content": base64.StdEncoding.EncodeToString([]byte(deployProva))})
		case r.Method == http.MethodGet && strings.HasPrefix(p, prj+"/repository/branches/"):
			if !rami[strings.TrimPrefix(r.URL.Path, "/projects/gruppo/infra/repository/branches/")] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && p == prj+"/repository/commits":
			commit = append(commit, corpo)
			rami[corpo["branch"].(string)] = true
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && p == prj+"/merge_requests":
			mr = append(mr, corpo)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"iid":7,"web_url":"https://gitlab.example.com/gruppo/infra/-/merge_requests/7"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	cfg := map[string]any{"provider": "gitlab", "base_url": srv.URL, "allow_insecure_http": true, "repo": "gruppo/infra", "token_env": "REMEDIATION_PR_TOKEN", "manifests": []string{"go.mod"}}
	asset := "https://gitlab.example.com/gruppo/infra"
	out, err := esegui(t, cfg, map[string]any{"findings": []any{misconfig(asset, "KSV017", "k8s/deploy.yaml", 6, 10)}})
	if err != nil {
		t.Fatal(err)
	}
	piano := pianoComeDalGate(t, out)
	cfg["mode"] = modoApply
	out, err = esegui(t, cfg, map[string]any{"plan": piano})
	if err != nil {
		t.Fatal(err)
	}
	es := perAzione(esitiDi(t, out), azAperta)
	if len(es) != 1 || es[0].Number != 7 || len(mr) != 1 || len(commit) != 1 {
		t.Fatalf("%+v %v %v", esitiDi(t, out), mr, commit)
	}
	if !strings.HasPrefix(mr[0]["title"].(string), "Draft: ") || commit[0]["start_branch"] != "main" {
		t.Fatalf("%v %v", mr[0], commit[0])
	}
	az := commit[0]["actions"].([]any)[0].(map[string]any)
	b, _ := base64.StdEncoding.DecodeString(az["content"].(string))
	if az["last_commit_id"] != "c0ffee" || !strings.Contains(string(b), "privileged: false") {
		t.Fatalf("commit: %v\n%s", az, b)
	}
}
