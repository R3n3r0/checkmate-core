package notifier

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
)

func init() { logger.InitLogger() }

// snapshotProvaFisso è uno snapshot realistico per i test.
func snapDiProva() Snapshot {
	return Snapshot{
		ID: 42, RunID: 7, WorkflowID: 3,
		Titolo: "Policy: nmap-scan (nmap@so), giro 1",
		Regola: "db:3",
		Motivo: "il bersaglio è fuori perimetro",
		Scade:  time.Now().UTC().Add(71 * time.Hour),
	}
}

func notifierConBase(base string) *Notifier {
	return &Notifier{BaseURL: base, now: func() time.Time { return time.Now().UTC() }}
}

// TestPayloadWebhook: il JSON del webhook ha i campi attesi, il ruolo
// operator, il richiedente escluso e il link quando c'è la base URL.
func TestPayloadWebhook(t *testing.T) {
	n := notifierConBase("https://console.example.com")
	m := n.componi(snapDiProva(), eventoApertura)
	var p map[string]any
	if err := json.Unmarshal(corpoWebhook(m), &p); err != nil {
		t.Fatal(err)
	}
	if p["type"] != "policy_approval" {
		t.Fatalf("type: %v", p["type"])
	}
	if p["approver_role"] != "operator" {
		t.Fatalf("approver_role: %v", p["approver_role"])
	}
	if p["requester_can_decide"] != false {
		t.Fatalf("requester_can_decide: %v", p["requester_can_decide"])
	}
	if p["rule"] != "db:3" {
		t.Fatalf("rule: %v", p["rule"])
	}
	if p["url"] != "https://console.example.com/approvals?id=42" {
		t.Fatalf("url: %v", p["url"])
	}
	if p["run"].(float64) != 7 || p["workflow"].(float64) != 3 {
		t.Fatalf("run/workflow: %v %v", p["run"], p["workflow"])
	}
}

// TestLinkOmessoSenzaBase: senza base URL il link si omette e il JSON non ha
// il campo url.
func TestLinkOmessoSenzaBase(t *testing.T) {
	n := notifierConBase("")
	m := n.componi(snapDiProva(), eventoApertura)
	if m.Link != "" {
		t.Fatalf("link: %q", m.Link)
	}
	var p map[string]any
	_ = json.Unmarshal(corpoWebhook(m), &p)
	if _, ok := p["url"]; ok {
		t.Fatal("url non va incluso senza base")
	}
}

// TestTestiDecisore: il testo fisso cita operator e l'esclusione di chi ha
// lanciato il run, in Slack ed email.
func TestTestiDecisore(t *testing.T) {
	n := notifierConBase("https://c.example")
	m := n.componi(snapDiProva(), eventoApertura)
	slack := string(corpoSlack(m))
	if !strings.Contains(slack, "operator") || !strings.Contains(slack, "non può decidere") {
		t.Fatalf("slack senza testo decisore: %s", slack)
	}
	email := corpoEmailTesto(m)
	if !strings.Contains(email, "operator") || !strings.Contains(email, "non può decidere") {
		t.Fatalf("email senza testo decisore: %s", email)
	}
}

// TestDedupKeyPagerDuty: la dedup_key è stabile per ID.
func TestDedupKeyPagerDuty(t *testing.T) {
	n := notifierConBase("https://c.example")
	m := n.componi(snapDiProva(), eventoApertura)
	var ev map[string]any
	if err := json.Unmarshal(corpoPagerDuty(m, "routingkey"), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["dedup_key"] != "policy-approval-42" {
		t.Fatalf("dedup_key: %v", ev["dedup_key"])
	}
	if ev["event_action"] != "trigger" {
		t.Fatalf("event_action: %v", ev["event_action"])
	}
	// La routing key non deve finire nei custom_details.
	raw, _ := json.Marshal(ev["payload"])
	if strings.Contains(string(raw), "routingkey") {
		t.Fatalf("routing key nel payload: %s", raw)
	}
}
