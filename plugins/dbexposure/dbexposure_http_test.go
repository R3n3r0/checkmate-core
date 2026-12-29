package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

// --- server HTTP finti ---------------------------------------------------

func avviaHTTP(t *testing.T, h http.HandlerFunc) int {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return portaDi(t, srv.URL)
}

func portaDi(t *testing.T, u string) int {
	t.Helper()
	p, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p.Port())
	return n
}

func json200(w http.ResponseWriter, v string) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, v)
}

func elasticFinto(auth bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if auth {
			w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8"`)
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":{"type":"security_exception"},"status":401}`)
			return
		}
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		json200(w, `{"name":"n1","cluster_name":"produzione","version":{"number":"8.11.1"},"tagline":"You Know, for Search"}`)
	}
}

func couchFinto(auth bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CouchDB/3.3.2 (Erlang OTP/24)")
		switch r.URL.Path {
		case "/":
			json200(w, `{"couchdb":"Welcome","version":"3.3.2"}`)
		case "/_all_dbs":
			if auth {
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"error":"unauthorized","reason":"You are not a server admin."}`)
				return
			}
			json200(w, `["_users","ordini"]`)
		default:
			http.NotFound(w, r)
		}
	}
}

func etcdFinto(auth bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			json200(w, `{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}`)
		case "/v3/kv/range":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["count_only"] != true {
				w.WriteHeader(http.StatusBadRequest) // la sonda deve chiedere solo il conteggio
				return
			}
			if auth {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":"etcdserver: user name is empty","code":3}`)
				return
			}
			json200(w, `{"header":{"cluster_id":"1","revision":"7"},"count":"12"}`)
		default:
			http.NotFound(w, r)
		}
	}
}

func dockerFinto(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/version" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	json200(w, `{"Version":"24.0.7","ApiVersion":"1.43","Os":"linux","Arch":"amd64"}`)
}

func kubeletFinto(auth bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pods" {
			http.NotFound(w, r)
			return
		}
		if auth {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, "Unauthorized")
			return
		}
		json200(w, `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"a","namespace":"kube-system"}},{"metadata":{"name":"b","namespace":"default"}}]}`)
	}
}
