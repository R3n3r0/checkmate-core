package exposuregraph

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
)

func TestCrownJewelEspostoConDebolezza(t *testing.T) {
	src := &sorgenteFinta{
		righe: []dto.FindingDTO{
			finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "high", 22),
			finding(1, "203.0.113.10", "open-port", "tcp/22", "info", 22),
			// Un host pubblico senza criticità: entry point, non bersaglio.
			finding(1, "198.51.100.7", "cve", "CVE-2023-1111", "critical", 443),
		},
		meta: map[string]model.AssetMeta{"203.0.113.10": meta("critical")},
	}
	rel := &relazioniFinte{}
	e := nuovo(src, rel)
	out := esegui(t, e, `{"source":"history","workflow_ids":[1]}`, nil)
	fs := percorsi(t, out)
	if len(fs) != 1 {
		t.Fatalf("percorsi: %+v", fs)
	}
	f := fs[0]
	a := findingkit.ImprontaEntita("asset", "203.0.113.10")
	if f.Kind != KindPercorso || f.Key != a+"/"+a || f.Asset != "203.0.113.10" {
		t.Fatalf("finding: %+v", f)
	}
	// high più un livello per il bersaglio critical.
	if f.Severity != plugincontract.SeverityCritical || !strings.Contains(f.Title, "esposto all'internet") {
		t.Fatalf("gravità o titolo: %s %q", f.Severity, f.Title)
	}
	membri := f.Evidence["members"].([]any)
	if len(membri) != 1 || membri[0] != src.righe[0].Fingerprint {
		t.Fatalf("membri: %+v", membri)
	}
	// Il filtro dello storico: aperti, attivi, del perimetro.
	if fl := src.filtri[0]; fl.Status != model.FindingOpen || fl.Triage != findings.TriageActive || len(fl.WorkflowIDs) != 1 || src.limiti[0] != DefaultMaxFindings+1 {
		t.Fatalf("filtro: %+v %d", fl, src.limiti[0])
	}
	if len(rel.filtro) != 1 {
		t.Fatalf("filtro delle relazioni: %v", rel.filtro)
	}
	s := sommario(out)
	if s["entry_points"] != 2 || s["targets"] != 1 || s["paths"] != 1 || s["findings_emitted"] != true {
		t.Fatalf("sommario: %+v", s)
	}
	// Il grafo dei percorsi: internet e il bersaglio.
	var g struct {
		Nodes []map[string]any `json:"nodes"`
		Edges []map[string]any `json:"edges"`
	}
	if err := json.Unmarshal(out.Render, &g); err != nil || len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("render: %s %v", out.Render, err)
	}
	if out.Data[PortGraph] == nil || len(out.Data[PortPaths].([]any)) != 1 {
		t.Fatalf("porte graph e paths: %+v", out.Data)
	}
	// Metadati del bersaglio per instradare a valle.
	lista := out.Data[plugincontract.FindingsPort].([]any)
	if lista[0].(map[string]any)["criticality"] != "critical" {
		t.Fatalf("campi dell'asset: %+v", lista[0])
	}
}

func TestMovimentoLateraleNellaZona(t *testing.T) {
	src := &sorgenteFinta{
		righe: []dto.FindingDTO{
			finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "high", 22),
			finding(2, "10.10.0.7", "cve", "CVE-2022-0001", "critical", 5432),
			// Un host della zona senza debolezze: raggiunto, non compromesso.
			finding(2, "10.10.0.8", "open-port", "tcp/80", "info", 80),
		},
		meta: map[string]model.AssetMeta{"10.10.0.7": meta("high", "crown-jewel"), "10.10.0.8": meta("critical")},
	}
	e := nuovo(src, &relazioniFinte{})
	cfg := `{"source":"history","zones":"[{\"name\":\"dmz\",\"cidrs\":[\"203.0.113.0/24\",\"10.10.0.0/24\"]}]"}`
	fs := percorsi(t, esegui(t, e, cfg, nil))
	if len(fs) != 1 {
		t.Fatalf("percorsi: %+v", fs)
	}
	f := fs[0]
	if f.Asset != "10.10.0.7" || f.Severity != plugincontract.SeverityCritical || f.Evidence["length"] != float64(2) {
		t.Fatalf("finding: %+v", f)
	}
	if !strings.Contains(f.Title, "a 10.10.0.7 via 203.0.113.10") || !strings.Contains(f.Detail, "(member-of) dmz") {
		t.Fatalf("testi: %q %q", f.Title, f.Detail)
	}
	if len(f.Evidence["members"].([]any)) != 2 {
		t.Fatalf("membri: %+v", f.Evidence["members"])
	}
	// Senza zone non c'è movimento laterale.
	if fs := percorsi(t, esegui(t, e, `{"source":"history"}`, nil)); len(fs) != 0 {
		t.Fatalf("percorsi senza zone: %+v", fs)
	}
	// Con max_depth 1 la zona è troppo lontana.
	if fs := percorsi(t, esegui(t, e, cfg[:len(cfg)-1]+`,"max_depth":1}`, nil)); len(fs) != 0 {
		t.Fatalf("percorsi con max_depth 1: %+v", fs)
	}
}

// k8s: internet → service → workload, il workload esegue un'immagine con
// una CVE critical e accede a un bucket. Tutto dagli ingressi del run.
func TestPercorsoCloudDalleRelazioniDelRun(t *testing.T) {
	cve := plugincontract.Finding{Asset: "ghcr.io/example/api:1.2", Kind: "package-vuln", Key: "npm/lodash/CVE-2021-23337",
		Severity: plugincontract.SeverityCritical, Title: "lodash"}
	rs := []findingkit.Relazione{
		findingkit.DaInternet(findingkit.RelInstrada, "service", "prod/service/shop"),
		findingkit.NuovaRelazione("service", "prod/service/shop", findingkit.RelInstrada, "workload", "prod/deployment/api"),
		findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelEsegue, "image", "ghcr.io/example/api:1.2"),
		findingkit.VersoFinding("image", "ghcr.io/example/api:1.2", cve),
		findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelAccede, "bucket", "backups"),
		// Un ruolo che il workload non può assumere: non è raggiungibile.
		findingkit.NuovaRelazione("identity", "ci", findingkit.RelPuoAssumere, "role", "admin"),
	}
	data := map[string]any{
		PortFindings:  plugincontract.FindingsData([]plugincontract.Finding{cve}),
		PortRelazioni: findingkit.RelazioniData(rs),
	}
	src := &sorgenteFinta{}
	e := nuovo(src, nil)
	out := esegui(t, e, `{"source":"run","target_kinds":["bucket","role"],"expected_inputs":2}`, data)
	fs := percorsi(t, out)
	if len(fs) != 1 {
		t.Fatalf("percorsi: %+v", fs)
	}
	f := fs[0]
	svc := findingkit.ImprontaEntita("service", "prod/service/shop")
	bkt := findingkit.ImprontaEntita("bucket", "backups")
	if f.Key != svc+"/"+bkt || f.Asset != "backups" || f.Severity != plugincontract.SeverityCritical {
		t.Fatalf("finding: %+v", f)
	}
	hops := f.Evidence["hops"].([]any)
	if len(hops) != 3 || hops[2].(map[string]any)["type"] != findingkit.RelAccede {
		t.Fatalf("passi: %+v", hops)
	}
	if m := f.Evidence["members"].([]any); len(m) != 1 || m[0] != cve.Fingerprint() {
		t.Fatalf("membri: %+v", m)
	}
	// Senza storico si leggono solo le impronte soppresse.
	if len(src.filtri) != 1 || src.filtri[0].Triage != findings.TriageSuppressed {
		t.Fatalf("filtri: %+v", src.filtri)
	}
	s := sommario(out)["sources"].(map[string]any)
	if s["inputs"] != 2 || s["relations_run"] != 6 || s["findings_run"] != 1 {
		t.Fatalf("sorgenti: %+v", s)
	}

	// Un falso positivo segnato nel triage non è una debolezza.
	fp := finding(1, cve.Asset, cve.Kind, cve.Key, "critical", 0)
	fp.TriageState = model.TriageFalsePositive
	src.righe = []dto.FindingDTO{fp}
	if fs := percorsi(t, esegui(t, e, `{"source":"run","target_kinds":["bucket"]}`, data)); len(fs) != 0 {
		t.Fatalf("percorsi con il falso positivo: %+v", fs)
	}

	// Un ingresso atteso che non arriva: niente findings.
	src.righe = nil
	out = esegui(t, e, `{"source":"run","target_kinds":["bucket"],"expected_inputs":2}`, map[string]any{PortRelazioni: data[PortRelazioni]})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings emessa con un ingresso mancante")
	}
	if !strings.Contains(strings.Join(sommario(out)["warnings"].([]string), " "), "1 ingressi su 2") {
		t.Fatalf("avvisi: %+v", sommario(out)["warnings"])
	}
}
