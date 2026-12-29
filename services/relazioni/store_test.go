package relazioni

import (
	"path/filepath"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/findingkit"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func nuovoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "rel.db")), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Relation{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func porta(rs ...findingkit.Relazione) map[string]any {
	return map[string]any{findingkit.PortaRelazioni: findingkit.RelazioniData(rs)}
}

func TestRegistraSostituisceLeRelazioniDelNodo(t *testing.T) {
	s := NewStore(nuovoDB(t))
	r1 := findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelGiraSu, "node", "worker-1")
	r2 := findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelEsegue, "image", "ghcr.io/example/api:1.2")
	r2.Attributi = map[string]any{"container": "api"}
	r3 := findingkit.DaInternet(findingkit.RelInstrada, "service", "prod/service/shop")

	n, err := s.Registra(1, 7, []Uscita{
		{NodeID: 10, Ran: true, Data: porta(r1, r2)},
		{NodeID: 11, Ran: true, Data: map[string]any{"result": 1}}, // nessuna relazione
		{NodeID: 12, Ran: true, Data: porta(r3)},
	})
	if err != nil || n != 3 {
		t.Fatalf("registra: %d %v", n, err)
	}
	rs, oltre, err := s.Leggi(nil, 100)
	if err != nil || oltre || len(rs) != 3 {
		t.Fatalf("leggi: %d %v %v", len(rs), oltre, err)
	}
	if rs[1].Attributi["container"] != "api" || rs[1].SrcKind != "workload" || rs[1].DstLabel != "ghcr.io/example/api:1.2" {
		t.Fatalf("relazione letta: %+v", rs[1])
	}

	// Il nodo 10 rigira con un arco solo: l'altro sparisce. Il nodo 12
	// fallisce: le sue restano. Un ciclo con un giro fallito non tocca nulla.
	n, err = s.Registra(2, 7, []Uscita{
		{NodeID: 10, Ran: true, Data: porta(r1)},
		{NodeID: 12, Ran: false},
		{NodeID: 13, Ran: true, Data: porta(r1)},
		{NodeID: 13, Ran: false},
	})
	if err != nil || n != 1 {
		t.Fatalf("secondo run: %d %v", n, err)
	}
	rs, _, _ = s.Leggi(nil, 100)
	if len(rs) != 2 {
		t.Fatalf("dopo il secondo run: %+v", rs)
	}
	// Lo stesso arco da due nodi o da due workflow è uno.
	if _, err := s.Registra(3, 8, []Uscita{{NodeID: 20, Ran: true, Data: porta(r1, r3)}}); err != nil {
		t.Fatal(err)
	}
	rs, _, _ = s.Leggi(nil, 100)
	if len(rs) != 2 {
		t.Fatalf("doppioni fra workflow: %d", len(rs))
	}
	rs, _, _ = s.Leggi([]uint{8}, 100)
	if len(rs) != 2 {
		t.Fatalf("solo il workflow 8: %d", len(rs))
	}
	rs, oltre, _ = s.Leggi(nil, 1)
	if len(rs) != 1 || !oltre {
		t.Fatalf("tetto: %d %v", len(rs), oltre)
	}

	db := s.db
	if err := CancellaNodi(db, 7, []uint{10}); err != nil {
		t.Fatal(err)
	}
	if err := CancellaWorkflow(db, 8); err != nil {
		t.Fatal(err)
	}
	var righe []model.Relation
	db.Find(&righe)
	if len(righe) != 1 || righe[0].NodeID != 12 {
		t.Fatalf("righe rimaste: %+v", righe)
	}
}

func TestRegistraIgnoraLeRelazioniNonValide(t *testing.T) {
	s := NewStore(nuovoDB(t))
	dati := map[string]any{findingkit.PortaRelazioni: []any{
		map[string]any{"src": "zz", "dst": "yy", "type": "runs"},
		map[string]any{"src": findingkit.ImprontaEntita("a", "1"), "dst": findingkit.ImprontaEntita("b", "2"), "type": "Non Kebab"},
	}}
	n, err := s.Registra(1, 1, []Uscita{{NodeID: 1, Ran: true, Data: dati}})
	if err != nil || n != 0 {
		t.Fatalf("registra: %d %v", n, err)
	}
}

func TestSenzaTabella(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "vuoto.db")), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := CancellaWorkflow(db, 1); err != nil {
		t.Fatal(err)
	}
	if err := CancellaNodi(db, 1, []uint{1}); err != nil {
		t.Fatal(err)
	}
	// Un run senza relazioni non tocca il database.
	if n, err := NewStore(db).Registra(1, 1, []Uscita{{NodeID: 1, Ran: true, Data: map[string]any{}}}); err != nil || n != 0 {
		t.Fatalf("registra: %d %v", n, err)
	}
}
