package findings

import (
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func tipi(ts []Transizione) map[string]model.FindingEventType {
	out := map[string]model.FindingEventType{}
	for _, t := range ts {
		out[t.Finding.Key] = t.Tipo
	}
	return out
}

// La registrazione parziale (prima di finding-events) seguita da quella di
// fine run con le stesse uscite più quelle dei nodi venuti dopo: gli eventi
// nello storico sono gli stessi di una registrazione sola.
func TestRecordRunPartialPoiFineRun(t *testing.T) {
	s, db := newStore(t)
	scan := func(fs ...plugincontract.Finding) NodeOutput {
		return NodeOutput{NodeID: 7, Ran: true, Output: out(fs...)}
	}
	if _, err := s.RecordRunNodes(1, 1, model.RunSuccess, []NodeOutput{scan(
		finding("h", "tcp/22", plugincontract.SeverityLow, "ssh"),
		finding("h", "tcp/80", plugincontract.SeverityMedium, "http"),
		finding("h", "tcp/21", plugincontract.SeverityHigh, "ftp"),
	)}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordRunNodes(2, 1, model.RunSuccess, []NodeOutput{scan(
		finding("h", "tcp/22", plugincontract.SeverityLow, "ssh"),
		finding("h", "tcp/80", plugincontract.SeverityMedium, "http"),
	)}, nil); err != nil {
		t.Fatal(err)
	}

	// Run 3: ssh cambia gravità, http cambia solo le evidenze, ftp ricompare,
	// telnet è nuovo; il 443 di un altro nodo non c'è più ma quel nodo non è
	// ancora stato eseguito.
	ssh := finding("h", "tcp/22", plugincontract.SeverityHigh, "ssh")
	http := finding("h", "tcp/80", plugincontract.SeverityMedium, "http")
	http.Evidence = map[string]any{"server": "nginx/1.25"}
	fase := []NodeOutput{scan(ssh, http,
		finding("h", "tcp/21", plugincontract.SeverityHigh, "ftp"),
		finding("h", "tcp/23", plugincontract.SeverityCritical, "telnet"),
	)}
	_, trans, err := s.RecordRunPartial(3, 1, true, fase)
	if err != nil {
		t.Fatal(err)
	}
	got := tipi(trans)
	want := map[string]model.FindingEventType{
		"tcp/22": model.FindingEventChanged, "tcp/80": model.FindingEventChanged,
		"tcp/21": model.FindingEventReopened, "tcp/23": model.FindingEventNew,
	}
	if len(got) != len(want) {
		t.Fatalf("transizioni %v, attese %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, atteso %s", k, got[k], v)
		}
	}
	for _, tr := range trans {
		switch tr.Finding.Key {
		case "tcp/22":
			if tr.GravitaPrecedente != "low" || len(tr.Cambi) != 1 || tr.Cambi[0] != CambioGravita {
				t.Errorf("ssh: %+v", tr)
			}
		case "tcp/80":
			if len(tr.Cambi) != 1 || tr.Cambi[0] != CambioEvidenze {
				t.Errorf("http: %+v", tr)
			}
		}
		if tr.Finding.ID == 0 {
			t.Errorf("%s senza id", tr.Finding.Key)
		}
	}

	// Fine run: le stesse uscite più un nodo venuto dopo.
	dopo := NodeOutput{NodeID: 9, Ran: true, Output: out(finding("h", "tcp/8080", plugincontract.SeverityLow, "alt"))}
	st, err := s.RecordRunNodes(3, 1, model.RunSuccess, append(fase, dopo), []uint{7, 9})
	if err != nil {
		t.Fatal(err)
	}
	if st.New != 1 || st.Changed+st.Reopened+st.Resolved != 0 {
		t.Fatalf("fine run: %+v, atteso solo il nuovo del nodo venuto dopo", st)
	}
	if e := eventTypes(t, db, byKey(t, db, "tcp/22").ID); !equalTypes(e, model.FindingEventNew, model.FindingEventChanged) {
		t.Fatalf("storico ssh: %v", e)
	}
	// Il cambio delle sole evidenze non entra nello storico.
	if e := eventTypes(t, db, byKey(t, db, "tcp/80").ID); !equalTypes(e, model.FindingEventNew) {
		t.Fatalf("storico http: %v", e)
	}
	if e := eventTypes(t, db, byKey(t, db, "tcp/21").ID); !equalTypes(e, model.FindingEventNew, model.FindingEventResolved, model.FindingEventReopened) {
		t.Fatalf("storico ftp: %v", e)
	}
}

// La risoluzione parziale vale solo per i nodi eseguiti che hanno guardato,
// mai con esiti in errore, e mai per i finding senza nodo o orfani (li
// risolve, se è il caso, la registrazione di fine run).
func TestRecordRunPartialRisoluzione(t *testing.T) {
	s, db := newStore(t)
	if _, err := s.RecordRunNodes(1, 1, model.RunSuccess, []NodeOutput{
		{NodeID: 7, Ran: true, Output: out(finding("h", "tcp/22", plugincontract.SeverityLow, "a"))},
		{NodeID: 8, Ran: true, Output: out(finding("h", "tcp/23", plugincontract.SeverityLow, "b"))},
		{NodeID: 0, Ran: true, Output: out(finding("h", "tcp/24", plugincontract.SeverityLow, "c"))},
	}, nil); err != nil {
		t.Fatal(err)
	}
	vuoto := plugincontract.Output{Data: map[string]any{"findings": []any{}}}

	// Esiti con errori: nulla si risolve.
	_, trans, err := s.RecordRunPartial(2, 1, false, []NodeOutput{{NodeID: 7, Ran: true, Output: vuoto}})
	if err != nil || len(trans) != 0 {
		t.Fatalf("con errori: %v %v", trans, err)
	}
	if byKey(t, db, "tcp/22").Status != model.FindingOpen {
		t.Fatal("risolto con esiti in errore")
	}

	// Il nodo 7 ha guardato, l'8 non ha emesso findings: solo tcp/22. Il
	// finding senza nodo resta aperto.
	_, trans, err = s.RecordRunPartial(3, 1, true, []NodeOutput{
		{NodeID: 7, Ran: true, Output: vuoto},
		{NodeID: 8, Ran: true, Output: plugincontract.Output{Data: map[string]any{"result": 1}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := tipi(trans); len(got) != 1 || got["tcp/22"] != model.FindingEventResolved {
		t.Fatalf("transizioni %v", got)
	}
	if trans[0].Finding.Status != model.FindingResolved || trans[0].Finding.ResolvedAt == nil {
		t.Fatalf("riga risolta: %+v", trans[0].Finding)
	}
	if byKey(t, db, "tcp/23").Status != model.FindingOpen || byKey(t, db, "tcp/24").Status != model.FindingOpen {
		t.Fatal("risolti finding di un nodo che non ha guardato o senza nodo")
	}
}
