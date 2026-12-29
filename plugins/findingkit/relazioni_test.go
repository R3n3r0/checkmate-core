package findingkit

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestImprontaEntita(t *testing.T) {
	a := ImprontaEntita("asset", "Web.Example.com")
	if a != ImprontaEntita("asset", " web.example.com ") {
		t.Fatal("l'impronta dipende da maiuscole o spazi")
	}
	if a == ImprontaEntita("service", "web.example.com") {
		t.Fatal("tipi diversi, stessa impronta")
	}
	if len(a) != 32 || !improntaValida.MatchString(a) {
		t.Fatalf("impronta %q", a)
	}
	// Un'entita' non collide con il finding che ha come asset lo stesso nome.
	f := plugincontract.Finding{Asset: "asset", Kind: "web.example.com", Key: ""}
	if f.Fingerprint() == a {
		t.Fatal("impronta di entita' uguale a quella di un finding")
	}
}

func TestRaccogliRelazioni(t *testing.T) {
	r1 := NuovaRelazione("workload", "prod/deployment/api", RelEsegue, "image", "ghcr.io/example/api:1.2")
	r1.Attributi = map[string]any{"container": "api"}
	f := plugincontract.Finding{Asset: "ghcr.io/example/api:1.2", Kind: "package-vuln", Key: "npm/lodash/CVE-2021-23337", Title: "lodash vulnerabile"}
	r2 := VersoFinding("image", "ghcr.io/example/api:1.2", f)
	if r2.Dst != f.Fingerprint() || r2.Src != r1.Dst || r2.DstKind != "finding" {
		t.Fatalf("relazione verso il finding: %+v", r2)
	}
	dati := RelazioniData([]Relazione{r1, r2})
	data := map[string]any{
		// collect: una lista di liste, con un doppione e voci non valide.
		"relations": []any{dati, []any{dati[0]}, map[string]any{"src": "x", "dst": r1.Dst, "type": "runs"}},
		// merge: un oggetto che contiene liste.
		"relations_b": map[string]any{"a": []any{map[string]any{"src": r1.Src, "dst": r1.Dst, "type": "Non Kebab"}}},
		"altro":       []any{map[string]any{"src": r1.Src, "dst": r2.Dst, "type": "runs"}},
	}
	got := RaccogliRelazioni(data, "relations", "relations_b")
	if len(got.Relazioni) != 2 || got.Doppioni != 1 || got.Scartate != 2 {
		t.Fatalf("raccolta: %d relazioni, %d doppioni, %d scartate", len(got.Relazioni), got.Doppioni, got.Scartate)
	}
	if got.Relazioni[0].Attributi["container"] != "api" || got.Relazioni[0].SrcLabel != "prod/deployment/api" {
		t.Fatalf("relazione letta: %+v", got.Relazioni[0])
	}
	// Nel runtime .so arriva la slice tipizzata.
	if g := RaccogliRelazioni(map[string]any{"relations": []Relazione{r1}}, "relations"); len(g.Relazioni) != 1 {
		t.Fatalf("slice tipizzata: %+v", g)
	}
}

func TestValidaRelazione(t *testing.T) {
	buona := NuovaRelazione("asset", "a", RelEspone, "service", "a:443/https")
	buona.SrcLabel = "riga\nfalsa\x1b[31m"
	buona.SrcKind = "Non Valido"
	if err := buona.Valida(); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(buona.SrcLabel, "\n\x1b") || buona.SrcKind != "" {
		t.Fatalf("etichette non ripulite: %+v", buona)
	}
	troppi := map[string]any{}
	for i := 0; i < maxAttributi+1; i++ {
		troppi[strings.Repeat("k", i+1)] = i
	}
	for nome, r := range map[string]Relazione{
		"src non impronta": {Src: "web", Dst: buona.Dst, Tipo: "exposes"},
		"tipo vuoto":       {Src: buona.Src, Dst: buona.Dst},
		"tipo lungo":       {Src: buona.Src, Dst: buona.Dst, Tipo: strings.Repeat("a", 65)},
		"troppi attributi": {Src: buona.Src, Dst: buona.Dst, Tipo: "exposes", Attributi: troppi},
		"attributi grandi": {Src: buona.Src, Dst: buona.Dst, Tipo: "exposes", Attributi: map[string]any{"x": strings.Repeat("a", maxAttributiByte)}},
	} {
		if err := r.Valida(); err == nil {
			t.Errorf("%s: accettata", nome)
		}
	}
}

func TestRaccogliRelazioniTetto(t *testing.T) {
	lista := make([]any, 0, MaxRelazioni+5)
	for i := 0; i < MaxRelazioni+5; i++ {
		r := NuovaRelazione("asset", "a", RelEspone, "service", "s"+strconv.Itoa(i))
		lista = append(lista, RelazioniData([]Relazione{r})[0])
	}
	got := RaccogliRelazioni(map[string]any{"relations": lista}, "relations")
	if len(got.Relazioni) != MaxRelazioni || got.Oltre != 5 {
		t.Fatalf("tetto: %d relazioni, %d oltre, %d doppioni", len(got.Relazioni), got.Oltre, got.Doppioni)
	}
}

func TestRenderGrafo(t *testing.T) {
	rs := []Relazione{
		NuovaRelazione("asset", "web.example.com", RelEspone, "service", "web.example.com:443/https"),
		NuovaRelazione("service", "web.example.com:443/https", RelInstrada, "workload", "prod/api"),
		{Src: ImprontaEntita("workload", "prod/api"), Dst: ImprontaEntita("asset", "web.example.com"), Tipo: "member-of"},
	}
	var g struct {
		Nodes     []struct{ ID, Label, Kind string }
		Edges     []struct{ Source, Target, Type string }
		Truncated bool
	}
	if err := json.Unmarshal(RenderGrafo(rs), &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 3 || len(g.Edges) != 3 || g.Truncated {
		t.Fatalf("grafo: %+v", g)
	}
	if g.Nodes[0].Label != "web.example.com" || g.Nodes[0].Kind != "asset" || g.Edges[1].Type != RelInstrada {
		t.Fatalf("nodi o archi: %+v", g)
	}

	// Oltre il tetto dei nodi: troncato.
	molte := make([]Relazione, 0, MaxNodiGrafo)
	for i := 0; i < MaxNodiGrafo; i++ {
		molte = append(molte, NuovaRelazione("asset", "a", RelEspone, "service", strings.Repeat("s", i+1)))
	}
	if err := json.Unmarshal(RenderGrafo(molte), &g); err != nil {
		t.Fatal(err)
	}
	if !g.Truncated || len(g.Nodes) != MaxNodiGrafo {
		t.Fatalf("troncato %v con %d nodi", g.Truncated, len(g.Nodes))
	}
}

func TestDaInternet(t *testing.T) {
	r := DaInternet(RelInstrada, "service", "prod/service/shop")
	if r.Src != ImprontaInternet() || r.SrcKind != TipoInternet || r.Dst != ImprontaEntita("service", "prod/service/shop") {
		t.Fatalf("relazione da internet: %+v", r)
	}
	if err := r.Valida(); err != nil {
		t.Fatal(err)
	}
}

func TestKindDerivati(t *testing.T) {
	for _, k := range []string{KindRisk, KindCorrelation, KindCompliance, KindSLA, KindRootCause,
		KindAttackPath, KindSSVC, KindRiskQuant, KindFPCandidate, KindIOCMatch} {
		if !Derivato(k) {
			t.Errorf("%s non risulta derivato", k)
		}
	}
	for _, k := range []string{"cve", "package-vuln", "open-port", "scanner-vuln", ""} {
		if Derivato(k) {
			t.Errorf("%s risulta derivato", k)
		}
	}
	fs := []plugincontract.Finding{{Kind: "cve"}, {Kind: KindAttackPath}, {Kind: "open-port"}, {Kind: KindSSVC}}
	if got := SenzaDerivati(fs); len(got) != 2 || got[0].Kind != "cve" || got[1].Kind != "open-port" {
		t.Errorf("SenzaDerivati: %+v", got)
	}
	if l := KindDerivati(); len(l) != 10 || !sort.StringsAreSorted(l) {
		t.Errorf("KindDerivati: %v", l)
	}
}
