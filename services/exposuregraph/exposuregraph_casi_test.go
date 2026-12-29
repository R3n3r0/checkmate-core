package exposuregraph

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Un bucket pubblico è raggiungibile con un arco di controllo dall'internet:
// basta da solo, senza debolezze.
func TestRisorsaPubblicaSenzaDebolezze(t *testing.T) {
	rel := &relazioniFinte{rs: []findingkit.Relazione{
		findingkit.DaInternet(findingkit.RelAccede, "bucket", "s3://public-backups"),
	}}
	e := nuovo(&sorgenteFinta{}, rel)
	fs := percorsi(t, esegui(t, e, `{"source":"history","target_kinds":["bucket"]}`, nil))
	if len(fs) != 1 || fs[0].Severity != plugincontract.SeverityHigh || len(fs[0].Evidence["members"].([]any)) != 0 {
		t.Fatalf("percorsi: %+v", fs)
	}
	if !strings.Contains(fs[0].Detail, "senza bisogno di debolezze") {
		t.Fatalf("dettaglio: %q", fs[0].Detail)
	}
}

// Un percorso che passa da un altro entry point lascia il posto a quello che
// parte da lì; l'asset di un finding con URL si unisce al nodo del suo host.
func TestPercorsoDominatoEAlias(t *testing.T) {
	src := &sorgenteFinta{
		righe: []dto.FindingDTO{
			finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "critical", 22),
			finding(1, "https://203.0.113.20", "web-vuln", "CVE-2021-41773/lfi", "high", 443),
			finding(1, "10.0.0.9", "cve", "CVE-2020-1472", "critical", 445),
		},
		meta: map[string]model.AssetMeta{"10.0.0.9": meta("critical")},
	}
	rel := &relazioniFinte{rs: []findingkit.Relazione{
		findingkit.NuovaRelazione("asset", "203.0.113.10", "ssh-trust", "asset", "https://203.0.113.20"),
		findingkit.NuovaRelazione("asset", "https://203.0.113.20", "ssh-trust", "asset", "10.0.0.9"),
	}}
	e := nuovo(src, rel)
	fs := percorsi(t, esegui(t, e, `{"source":"history"}`, nil))
	if len(fs) != 1 {
		t.Fatalf("percorsi: %+v", fs)
	}
	if !strings.Contains(fs[0].Title, "via 203.0.113.20") || fs[0].Evidence["length"] != float64(1) {
		t.Fatalf("percorso: %q %v", fs[0].Title, fs[0].Evidence["length"])
	}
}

func TestStabileFraUnRunELAltro(t *testing.T) {
	src := &sorgenteFinta{
		righe: []dto.FindingDTO{
			finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "high", 22),
			finding(2, "10.10.0.7", "cve", "CVE-2022-0001", "critical", 5432),
			finding(2, "10.10.0.9", "cve", "CVE-2022-0002", "critical", 5432),
		},
		meta: map[string]model.AssetMeta{"10.10.0.7": meta("critical"), "10.10.0.9": meta("critical")},
	}
	e := nuovo(src, &relazioniFinte{})
	cfg := `{"zones":"[{\"name\":\"dmz\",\"cidrs\":[\"0.0.0.0/0\"]}]"}`
	a, _ := json.Marshal(esegui(t, e, cfg, nil).Data[plugincontract.FindingsPort])
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(esegui(t, e, cfg, nil).Data[plugincontract.FindingsPort])
		if string(a) != string(b) {
			t.Fatalf("uscita diversa fra due esecuzioni:\n%s\n%s", a, b)
		}
	}
}

func TestTettiENienteFindings(t *testing.T) {
	righe := []dto.FindingDTO{
		finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "critical", 22),
		finding(1, "203.0.113.11", "cve", "CVE-2024-6387", "critical", 22),
		finding(1, "203.0.113.12", "cve", "CVE-2024-6387", "critical", 22),
	}
	m := map[string]model.AssetMeta{"203.0.113.10": meta("critical"), "203.0.113.11": meta("critical"), "203.0.113.12": meta("critical")}
	e := nuovo(&sorgenteFinta{righe: righe, meta: m}, &relazioniFinte{})
	casi := map[string]string{
		`{"max_findings":2}`:                    "più di 2 finding",
		`{"max_paths":2}`:                       "più di 2 percorsi",
		`{"source":"both","expected_inputs":1}`: "0 ingressi su 1",
	}
	for cfg, avviso := range casi {
		out := esegui(t, e, cfg, nil)
		if _, ok := out.Data[plugincontract.FindingsPort]; ok {
			t.Errorf("%s: findings emessa", cfg)
		}
		if w, _ := sommario(out)["warnings"].([]string); !strings.Contains(strings.Join(w, " "), avviso) {
			t.Errorf("%s: avvisi %v", cfg, w)
		}
	}
	// Relazioni materializzate oltre il tetto.
	e.Relazioni = &relazioniFinte{oltre: true}
	if _, ok := esegui(t, e, `{}`, nil).Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessa con le relazioni troncate")
	}
}

// TestKindDerivatiNonSonoDebolezze: i finding derivati (proposte di falso
// positivo, perdite stimate, IOC ritrovati, decisioni SSVC) riassumono altri
// finding e non aprono un percorso da soli.
func TestKindDerivatiNonSonoDebolezze(t *testing.T) {
	righe := []dto.FindingDTO{}
	for _, k := range findingkit.KindDerivati() {
		righe = append(righe, finding(1, "203.0.113.10", k, "x/"+k, "critical", 22))
	}
	src := &sorgenteFinta{righe: righe, meta: map[string]model.AssetMeta{"203.0.113.10": meta("critical")}}
	out := esegui(t, nuovo(src, &relazioniFinte{}), `{"source":"history"}`, nil)
	if fs := percorsi(t, out); len(fs) != 0 {
		t.Fatalf("i kind derivati non sono debolezze: %+v", fs)
	}
	// Con una debolezza vera il percorso c'è, e i derivati non ne sono membri.
	src.righe = append(src.righe, finding(1, "203.0.113.10", "cve", "CVE-2024-6387", "high", 22))
	fs := percorsi(t, esegui(t, nuovo(src, &relazioniFinte{}), `{"source":"history"}`, nil))
	if len(fs) != 1 || len(fs[0].Evidence["members"].([]any)) != 1 {
		t.Fatalf("percorsi: %+v", fs)
	}
}
