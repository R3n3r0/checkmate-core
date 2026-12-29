package main

import (
	"testing"
)

func TestLeggiSpecificaOpenAPI(t *testing.T) {
	s, err := LeggiSpecifica([]byte(specProva), 100)
	if err != nil {
		t.Fatal(err)
	}
	if s.Formato != "openapi" || s.Versione != "3.0.3" || s.Titolo != "Negozio" {
		t.Fatalf("intestazione: %+v", s)
	}
	if s.Schemi["bearer"] != "http/bearer" || len(s.Schemi) != 1 {
		t.Errorf("schemi: %v", s.Schemi)
	}
	op := map[string]Operazione{}
	for _, o := range s.Operazioni {
		op[o.Metodo+" "+o.Path] = o
	}
	casi := []struct {
		nome             string
		anonima, senzaPa bool
	}{
		{"GET /health", false, true},
		{"GET /public", true, true},
		{"POST /items", true, true},
		{"GET /items/{id}", false, false},
		{"DELETE /items/{id}", true, false},
		{"GET /search", false, false},
	}
	for _, c := range casi {
		o, ok := op[c.nome]
		if !ok {
			t.Errorf("%s mancante", c.nome)
			continue
		}
		if o.Anonima != c.anonima || o.SenzaParametri != c.senzaPa {
			t.Errorf("%s: anonima %v senza parametri %v, attesi %v %v", c.nome, o.Anonima, o.SenzaParametri, c.anonima, c.senzaPa)
		}
	}
	if len(s.Server) != 4 {
		t.Errorf("server: %v", s.Server)
	}
}

func TestLeggiSpecificaSwagger2YAML(t *testing.T) {
	y := `swagger: "2.0"
info: {title: Vecchia, version: "1"}
host: api.example.com
basePath: /v1
schemes: [http, https]
securityDefinitions:
  key: {type: apiKey, in: header, name: X-Key}
paths:
  /users:
    get:
      security:
        - key: []
    post:
      parameters:
        - {name: body, in: body, schema: {}}
  /ping:
    head: {}
`
	s, err := LeggiSpecifica([]byte(y), 100)
	if err != nil {
		t.Fatal(err)
	}
	if s.Formato != "swagger" || s.BasePath != "/v1" {
		t.Fatalf("intestazione: %+v", s)
	}
	if len(s.Server) != 2 || s.Server[0] != "http://api.example.com/v1" {
		t.Errorf("server: %v", s.Server)
	}
	if len(s.Operazioni) != 3 {
		t.Fatalf("operazioni: %+v", s.Operazioni)
	}
	for _, o := range s.Operazioni {
		switch o.Metodo + " " + o.Path {
		case "GET /users":
			if o.Anonima || len(o.Sicurezza) != 1 || o.Sicurezza[0] != "key" {
				t.Errorf("GET /users: %+v", o)
			}
		case "POST /users":
			if !o.Anonima || o.SenzaParametri {
				t.Errorf("POST /users: %+v", o)
			}
		case "HEAD /ping":
			if !o.Anonima || !o.SenzaParametri {
				t.Errorf("HEAD /ping: %+v", o)
			}
		}
	}
}

func TestLeggiSpecificaRifiuta(t *testing.T) {
	for _, c := range []string{
		`<html><body>app</body></html>`,
		`{"name":"package.json"}`,
		`{"openapi":"4.0.0","paths":{}}`,
		`{"swagger":"1.2"}`,
		`[1,2,3]`,
		``,
		// Un'esplosione di alias YAML: yaml.v3 la rifiuta.
		"a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]\ni: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n",
	} {
		if _, err := LeggiSpecifica([]byte(c), 100); err == nil {
			t.Errorf("accettato: %.40q", c)
		}
	}
}

func TestLeggiSpecificaTroncata(t *testing.T) {
	s, err := LeggiSpecifica([]byte(specProva), 2)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Troncata || len(s.Operazioni) != 2 {
		t.Errorf("troncata %v, %d operazioni", s.Troncata, len(s.Operazioni))
	}
}
