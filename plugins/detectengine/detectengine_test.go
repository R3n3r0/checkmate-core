package detectengine

import (
	"net/http"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// esitoPer cerca un esito per ID fra quelli ritornati.
func esitoPer(esiti []Esito, id string) *Esito {
	for i := range esiti {
		if esiti[i].RegolaID == id {
			return &esiti[i]
		}
	}
	return nil
}

func TestBuiltinCompila(t *testing.T) {
	m, err := Builtin()
	if err != nil {
		t.Fatalf("il ruleset embedded non compila: %v", err)
	}
	if len(m.IDRegole()) == 0 {
		t.Fatal("ruleset embedded vuoto")
	}
}

func TestBuiltinGitHead(t *testing.T) {
	m, _ := Builtin()
	r := Risposta{Stato: 200, Corpo: []byte("ref: refs/heads/main\n")}
	if esitoPer(m.Valuta(r), "exposed-git-head") == nil {
		t.Fatal("exposed-git-head non ha combaciato su un .git/HEAD valido")
	}
	// Una pagina HTML qualunque non deve far scattare la regola.
	no := Risposta{Stato: 200, Corpo: []byte("<html>ciao</html>")}
	if esitoPer(m.Valuta(no), "exposed-git-head") != nil {
		t.Fatal("exposed-git-head falso positivo su HTML")
	}
}

func TestBuiltinDotenv(t *testing.T) {
	m, _ := Builtin()
	r := Risposta{Stato: 200, Corpo: []byte("DB_HOST=localhost\nAPP_SECRET=abcdef123\n")}
	if esitoPer(m.Valuta(r), "exposed-dotenv") == nil {
		t.Fatal("exposed-dotenv non ha combaciato")
	}
	// Senza chiavi sensibili, il pre-filtro a parole ferma la regola.
	no := Risposta{Stato: 200, Corpo: []byte("DB_HOST=localhost\nPORT=8080\n")}
	if esitoPer(m.Valuta(no), "exposed-dotenv") != nil {
		t.Fatal("exposed-dotenv falso positivo senza chiavi sensibili")
	}
}

func TestBuiltinPhpInfoVersione(t *testing.T) {
	m, _ := Builtin()
	corpo := "<html><head><title>phpinfo()</title></head><body>PHP Version 8.2.11</body></html>"
	r := Risposta{Stato: 200, Corpo: []byte(corpo)}
	e := esitoPer(m.Valuta(r), "php-info")
	if e == nil {
		t.Fatal("php-info non ha combaciato")
	}
	if e.Versione != "8.2.11" {
		t.Fatalf("versione PHP = %q, voluto 8.2.11", e.Versione)
	}
}

func TestBuiltinServerHeader(t *testing.T) {
	m, _ := Builtin()
	r := Risposta{Stato: 200, Header: http.Header{"Server": {"nginx/1.25.3"}}, Corpo: []byte("x")}
	e := esitoPer(m.Valuta(r), "server-version-header")
	if e == nil {
		t.Fatal("server-version-header non ha combaciato")
	}
	if e.Versione != "1.25.3" {
		t.Fatalf("versione server = %q, voluto 1.25.3", e.Versione)
	}
	if _, ok := e.Prove["header:server"]; !ok {
		t.Fatalf("prova dell'header assente: %v", e.Prove)
	}
}

func TestStatoGating(t *testing.T) {
	m, _ := Builtin()
	// Stesso corpo di un git HEAD ma con 404: la regola vuole 200.
	r := Risposta{Stato: 404, Corpo: []byte("ref: refs/heads/main\n")}
	if esitoPer(m.Valuta(r), "exposed-git-head") != nil {
		t.Fatal("la regola non deve scattare fuori dagli stati ammessi")
	}
}

func TestNega(t *testing.T) {
	reg := []Regola{{
		ID: "no-csp", Kind: "http-header", Titolo: "CSP assente", Gravita: plugincontract.SeverityLow,
		Match: []Match{{Dove: "header", Header: "Content-Security-Policy", Regex: ".", Nega: true}},
	}}
	m, err := Compila(reg)
	if err != nil {
		t.Fatalf("compila: %v", err)
	}
	// Header assente -> la condizione negata vale -> esito.
	if esitoPer(m.Valuta(Risposta{Stato: 200, Corpo: []byte("x")}), "no-csp") == nil {
		t.Fatal("la regola negata deve scattare quando l'header manca")
	}
	// Header presente -> niente esito.
	conCSP := Risposta{Stato: 200, Header: http.Header{"Content-Security-Policy": {"default-src 'self'"}}, Corpo: []byte("x")}
	if esitoPer(m.Valuta(conCSP), "no-csp") != nil {
		t.Fatal("la regola negata non deve scattare quando l'header c'e'")
	}
}

func TestMatchANDFraCondizioni(t *testing.T) {
	// Due condizioni: entrambe devono valere.
	reg := []Regola{{
		ID: "due", Kind: "x", Titolo: "t", Gravita: plugincontract.SeverityInfo,
		Match: []Match{
			{Dove: "corpo", Parole: []string{"alfa"}},
			{Dove: "corpo", Parole: []string{"beta"}},
		},
	}}
	m, _ := Compila(reg)
	if esitoPer(m.Valuta(Risposta{Corpo: []byte("alfa")}), "due") != nil {
		t.Fatal("non deve scattare con una sola condizione soddisfatta")
	}
	if esitoPer(m.Valuta(Risposta{Corpo: []byte("alfa e beta")}), "due") == nil {
		t.Fatal("deve scattare con entrambe le condizioni")
	}
}

func TestCompilaErrori(t *testing.T) {
	casi := []struct {
		nome string
		reg  Regola
	}{
		{"id vuoto", Regola{ID: "", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Parole: []string{"x"}}}}},
		{"id maiuscolo", Regola{ID: "Bad", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Parole: []string{"x"}}}}},
		{"gravita invalida", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "boh", Match: []Match{{Dove: "corpo", Parole: []string{"x"}}}}},
		{"senza match", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "info"}},
		{"dove ignoto", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "piede", Parole: []string{"x"}}}}},
		{"header senza nome", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "header", Regex: "x"}}}},
		{"regex invalida", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Regex: "("}}}},
		{"versione senza regex", Regola{ID: "ok", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Parole: []string{"x"}, Versione: true}}}},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			if _, err := Compila([]Regola{c.reg}); err == nil {
				t.Fatalf("%s: atteso errore di compilazione", c.nome)
			}
		})
	}
}

func TestCompilaIDDuplicato(t *testing.T) {
	reg := []Regola{
		{ID: "dup", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Parole: []string{"x"}}}},
		{ID: "dup", Kind: "k", Titolo: "t", Gravita: "info", Match: []Match{{Dove: "corpo", Parole: []string{"y"}}}},
	}
	if _, err := Compila(reg); err == nil {
		t.Fatal("atteso errore su ID duplicato")
	}
}
