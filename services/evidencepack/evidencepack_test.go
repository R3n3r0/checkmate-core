package evidencepack

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
)

// registroFinto risponde solo per "altro@subprocess".
type registroFinto struct{ chiamate []string }

func (r *registroFinto) Execute(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
	r.chiamate = append(r.chiamate, id)
	return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
}
func (r *registroFinto) ManifestOf(id string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{Name: "altro"}, id == "altro@subprocess"
}
func (r *registroFinto) Get(id string) (pluginhost.Entry, bool) {
	return pluginhost.Entry{ID: id}, id == "altro@subprocess"
}
func (r *registroFinto) List() []pluginhost.Entry {
	return []pluginhost.Entry{{ID: "zeta@subprocess"}, {ID: "altro@subprocess"}}
}

var ora = time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)

func tp(t time.Time) *time.Time { return &t }

// sorgenteFinta risponde con finding preparati, come Each del Store: gli
// aperti più i risolti dal RisoltiDal del filtro.
type sorgenteFinta struct {
	finding []dto.FindingDTO
	filtri  []findings.Filter
	err     error
}

func (s *sorgenteFinta) Each(f findings.Filter, limit int, fn func(dto.FindingDTO) error) error {
	s.filtri = append(s.filtri, f)
	if s.err != nil {
		return s.err
	}
	for i, x := range s.finding {
		if i == limit {
			break
		}
		if err := fn(x); err != nil {
			return err
		}
	}
	return nil
}

func (s *sorgenteFinta) ContaEventi(_ findings.Filter, tipo model.FindingEventType, _, _ time.Time) (int64, error) {
	if tipo == model.FindingEventNew {
		return 4, nil
	}
	return 2, nil
}

func (s *sorgenteFinta) PoliticaSLA() findings.SLA { return findings.DefaultSLA() }

type archivioFinto struct {
	run []RigaRun
	inv []string
}

func (a *archivioFinto) Run(_, _ time.Time, _ []uint, _ *accesso.Accesso) ([]RigaRun, error) {
	return a.run, nil
}
func (a *archivioFinto) Inventario(string, *accesso.Accesso) ([]string, error) { return a.inv, nil }

func firmatarioDiProva() *Firmatario {
	return NuovoFirmatario(func() ([]byte, error) { return bytes.Repeat([]byte{7}, 32), nil })
}

// fixtureFinding: un critical aperto in ritardo, un high con rischio
// accettato, un medium risolto entro SLA, un high risolto in ritardo, un
// compliance NIS2 aperto e uno DORA, e un titolo con una formula.
func fixtureFinding() []dto.FindingDTO {
	visto := ora.AddDate(0, 0, -1)
	return []dto.FindingDTO{
		{ID: 1, Host: "10.0.0.5", Asset: "10.0.0.5:443", Kind: "cve", Key: "CVE-2026-1", Severity: "critical", Title: "=HYPERLINK(\"x\")",
			Status: model.FindingOpen, FirstSeen: ora.AddDate(0, 0, -30), LastSeen: visto, DueAt: tp(ora.AddDate(0, 0, -23)), Overdue: true,
			Evidence: map[string]any{"blob": strings.Repeat("é", 3000)}},
		{ID: 2, Host: "10.0.0.6", Asset: "10.0.0.6:22", Kind: "ssh-algorithm", Key: "cbc", Severity: "high", Title: "CBC",
			Status: model.FindingOpen, FirstSeen: ora.AddDate(0, 0, -10), LastSeen: visto, TriageState: model.TriageAcceptedRisk,
			TriageReason: "rete isolata", TriageExpiresAt: tp(ora.AddDate(0, 3, 0)), TriageUpdatedBy: "ciso"},
		{ID: 3, Host: "10.0.0.5", Kind: "tls-protocol", Key: "tls1.0", Severity: "medium", Status: model.FindingResolved,
			FirstSeen: ora.AddDate(0, 0, -40), LastSeen: ora.AddDate(0, 0, -20), ResolvedAt: tp(ora.AddDate(0, 0, -20)), DueAt: tp(ora.AddDate(0, 0, 50))},
		{ID: 4, Host: "fuori.example", Kind: "web-vuln", Key: "x", Severity: "high", Status: model.FindingResolved,
			FirstSeen: ora.AddDate(0, 0, -80), LastSeen: ora.AddDate(0, 0, -5), ResolvedAt: tp(ora.AddDate(0, 0, -5)), DueAt: tp(ora.AddDate(0, 0, -50))},
		{ID: 5, Asset: "workflow", Kind: "compliance", Key: "nis2/21(2)(e)", Severity: "critical", Status: model.FindingOpen,
			FirstSeen: ora.AddDate(0, 0, -3), LastSeen: visto, Evidence: map[string]any{"findings": 3.0, "asset_count": 2.0, "control_title": "Vulnerabilità"}},
		{ID: 6, Asset: "workflow", Kind: "compliance", Key: "dora/9(4)(f)", Severity: "critical", Status: model.FindingOpen,
			FirstSeen: ora.AddDate(0, 0, -3), LastSeen: visto, Evidence: map[string]any{"findings": 1.0, "asset_count": 1.0}},
	}
}

func nuovoExecutor(src *sorgenteFinta) *Executor {
	e := New(&registroFinto{})
	e.now = func() time.Time { return ora }
	e.Findings = src
	e.Archivio = &archivioFinto{
		run: []RigaRun{{WorkflowID: 1, Workflow: "Perimetro", Totali: 13, Riusciti: 12, Falliti: 1, Ultimo: ora.AddDate(0, 0, -1)}},
		inv: []string{"10.0.0.5", "10.0.0.6", "10.0.0.7"},
	}
	e.Firma = firmatarioDiProva()
	return e
}

func esegui(t *testing.T, e *Executor, cfg string, data map[string]any) plugincontract.Output {
	t.Helper()
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(cfg), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// apri decodifica l'allegato e ritorna i file dello ZIP.
func apri(t *testing.T, out plugincontract.Output) map[string][]byte {
	t.Helper()
	a, ok := out.Data[PortAttachment].(map[string]any)
	if !ok {
		t.Fatalf("attachment assente: %v", out.Data[PortResult])
	}
	if a["content_type"] != "application/zip" || !strings.HasSuffix(a["filename"].(string), ".zip") {
		t.Fatalf("allegato: %v %v", a["content_type"], a["filename"])
	}
	raw, err := base64.StdEncoding.DecodeString(a["base64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	file := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		file[f.Name] = b
	}
	return file
}

func leggiCSV(t *testing.T, b []byte) [][]string {
	t.Helper()
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})))
	righe, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return righe
}
