package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"

	"gorm.io/gorm"
)

// TestBersagliDelNodo: i bersagli vengono dai campi della config riconosciuti
// dal nome o dichiarati con x-target (non i destinatari email), anche
// annidati e in liste o stringhe con più voci, e dagli host degli ingressi;
// normalizzati, senza doppioni, in ordine.
func TestBersagliDelNodo(t *testing.T) {
	config := json.RawMessage(`{
		"host": "Example.COM:443",
		"targets": "a.example, b.example;c.example",
		"etichetta": "dichiarato.example",
		"to": "chi@posta.example",
		"note": "non-bersaglio.example",
		"sorgenti": [{"base_url": "https://api.example/v1?x=1"}, {"nome": "niente.example"}],
		"cidrs": ["10.0.0.0/24", "10.0.0.7/24"],
		"porte": 443
	}`)
	schema := json.RawMessage(`{"type":"object","properties":{
		"etichetta": {"type":"string","x-target":"host"},
		"to": {"type":"string","x-target":"email"}
	}}`)
	rc := nodo.Bersagli(config, schema, nodo.Host([]string{"example.com", "10.1.1.1", "web.example"}), false)
	want := []string{"10.0.0.0/24", "10.1.1.1", "a.example", "api.example", "b.example", "c.example", "dichiarato.example", "example.com", "web.example"}
	if !reflect.DeepEqual(rc.Bersagli, want) || rc.Fuori != 0 || rc.ForseAltri || len(rc.Ambigui) != 0 {
		t.Fatalf("bersagli = %+v, attesi %v", rc, want)
	}

	// Config illeggibile o vuota: solo gli ingressi.
	if rc := nodo.Bersagli(json.RawMessage(`{`), nil, nodo.Host([]string{"x.example"}), false); !reflect.DeepEqual(rc.Bersagli, []string{"x.example"}) {
		t.Fatalf("config illeggibile: %+v", rc)
	}
	if rc := nodo.Bersagli(nil, nil, nil, false); len(rc.Bersagli) != 0 {
		t.Fatalf("niente: %+v", rc)
	}
}

// TestBersagliOltreIlTetto: oltre policy.MaxBersagli i bersagli si contano
// come rimasti fuori e la raccolta è incompleta, come quando chi ha raccolto
// gli ingressi si è fermato; il motivo registrato lo dice, quello della
// decisione no.
func TestBersagliOltreIlTetto(t *testing.T) {
	if nodo.MaxBersagli != policy.MaxBersagli || policy.MaxBersagli != 1000 {
		t.Fatalf("tetti %d e %d, attesi 1000 tutti e due", nodo.MaxBersagli, policy.MaxBersagli)
	}
	host := make([]string, 0, nodo.MaxBersagli+50)
	for i := range nodo.MaxBersagli + 50 {
		host = append(host, fmt.Sprintf("h%04d.lab.example", i))
	}
	ingressi := nodo.Host(host)
	config := json.RawMessage(`{"hosts":["c1.lab.example","c2.lab.example"]}`)
	rc := nodo.Bersagli(config, nil, ingressi, false)
	// Raccolti: 2 dalla config e 998 dagli ingressi, gli altri 52 fuori.
	if len(rc.Bersagli) != policy.MaxBersagli || rc.Fuori != 52 || rc.ForseAltri || !nodo.Incompleti(rc.Fuori, rc.ForseAltri) {
		t.Fatalf("%d bersagli, fuori %d (forse %v)", len(rc.Bersagli), rc.Fuori, rc.ForseAltri)
	}
	// Al tetto esatto: completi.
	rc = nodo.Bersagli(nil, nil, ingressi[:nodo.MaxBersagli], false)
	if len(rc.Bersagli) != nodo.MaxBersagli || nodo.Incompleti(rc.Fuori, rc.ForseAltri) {
		t.Fatalf("al tetto: %+v", rc.Fuori)
	}
	// Ingressi raccolti a metà: incompleti anche sotto il tetto.
	if rc = nodo.Bersagli(nil, nil, ingressi[:3], true); rc.Fuori != 0 || !rc.ForseAltri {
		t.Fatalf("ingressi incompleti: fuori %d, forse %v", rc.Fuori, rc.ForseAltri)
	}
	// Una config più profonda dei limiti della visita: incompleta.
	if rc = nodo.Bersagli(json.RawMessage(`{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"host":"x.example"}}}}}}}}`), nil, nil, false); !rc.ForseAltri {
		t.Fatal("config oltre la profondità: attesa incompleta")
	}

	// Le regole delle variabili non guardano i bersagli: decidiNodo non li
	// estrae, e il motivo registrato è quello della decisione, senza il
	// tetto.
	regole := policy.DaAmbiente(func(string) string { return "" })
	if regole.GuardaBersagli() {
		t.Fatal("le regole delle variabili non guardano i bersagli")
	}
	d, motivo := decidiNodo(context.Background(), regole, time.Time{}, 1, model.Node{Model: gorm.Model{ID: 1}, PluginID: "x@so"}, pluginhost.Entry{}, config, ingressi, true)
	if d.Esito != policy.EsitoConsenti || d.Regola != policy.RegolaCompatibilita {
		t.Fatalf("decisione %+v", d)
	}
	if motivo != d.Motivo || strings.Contains(motivo, "tetto") {
		t.Fatalf("motivo %q, della decisione %q", motivo, d.Motivo)
	}

	// In applica, un team con gli ambiti: oltre il tetto si nega, e il
	// motivo registrato dice anche quanti sono rimasti fuori.
	m, err := policy.ParseModello("*.lab.example", policy.OpzioniPerimetro)
	if err != nil {
		t.Fatal(err)
	}
	regole = policy.Nuovo(policy.Regola{ID: "db:1", Team: "a", Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{m}}).
		ConModalita(map[string]policy.Modalita{"a": policy.ModalitaApplica})
	run := runctx.Nuovo(7, 1, nil)
	run.Team = "a"
	ctx := runctx.ConRun(context.Background(), run)
	d, motivo = decidiNodo(ctx, regole, time.Time{}, 1, model.Node{Model: gorm.Model{ID: 1}, PluginID: "x@so"}, pluginhost.Entry{}, config, ingressi, false)
	if d.Esito != policy.EsitoNega || d.Regola != "bersagli:a" || !strings.Contains(d.Motivo, "troppi bersagli") {
		t.Fatalf("oltre il tetto in applica: %+v", d)
	}
	if !strings.HasPrefix(motivo, d.Motivo) || !strings.Contains(motivo, "52 bersagli oltre il tetto") {
		t.Fatalf("motivo registrato %q", motivo)
	}
	d, _ = decidiNodo(ctx, regole, time.Time{}, 1, model.Node{Model: gorm.Model{ID: 1}, PluginID: "x@so"}, pluginhost.Entry{}, config, ingressi[:10], false)
	if d.Esito != policy.EsitoConsenti || d.Regola != "bersagli:a" || d.Motivo != "12 bersagli negli ambiti autorizzati" {
		t.Fatalf("dentro gli ambiti: %+v", d)
	}
}

// TestRichiestaDelNodo: soggetto, origine e team vengono dal run del
// contesto, gli effetti dal manifest con il default prudente.
func TestRichiestaDelNodo(t *testing.T) {
	if got := nodo.Effetti(plugincontract.Manifest{}); !reflect.DeepEqual(got, []string{"net:public", "net:private", "intrusive"}) {
		t.Fatalf("effetti di default: %v", got)
	}
	m := plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectSecrets, plugincontract.EffectNetPublic}}
	if got := nodo.Effetti(m); !reflect.DeepEqual(got, []string{"net:public", "secrets"}) {
		t.Fatalf("effetti dichiarati: %v", got)
	}

	t.Setenv(policy.EnvSegretiTeam, "S@a")
	rc := runctx.Nuovo(7, 3, nil)
	rc.Team = "b"
	rc.Lancio = runctx.Lancio{Soggetto: soggettoTrigger(9), Origine: policy.OrigineCron}
	ctx := runctx.ConRun(context.Background(), rc)
	d, motivo := decidiNodo(ctx, policy.DaAmbiente(os.Getenv), time.Time{}, 3, model.Node{Model: gorm.Model{ID: 4}, PluginID: "p@so"}, pluginhost.Entry{Manifest: m}, json.RawMessage(`{"key_env":"S"}`), nil, false)
	if d.Esito != policy.EsitoNega || d.Regola != "env:PLUGIN_SECRET_TEAMS:S" || motivo != d.Motivo {
		t.Fatalf("decisione %+v, motivo %q", d, motivo)
	}
	if esitoDelNodo(d) == nil || esitoDelNodo(d).Error() != d.Motivo {
		t.Fatalf("errore del nodo negato: %v", esitoDelNodo(d))
	}
	if err := esitoDelNodo(policy.Decisione{Esito: policy.EsitoApprovazione}); err == nil {
		t.Fatal("un esito non gestito deve fermare il nodo")
	}

	// lancioDelRun: senza segno nel contesto resta il trigger del run.
	tr := uint(5)
	l := lancioDelRun(context.Background(), model.WorkflowRun{TriggerID: &tr}, "cron", "")
	if l.Soggetto.Tipo != policy.SoggettoTrigger || l.Soggetto.Nome != "trigger 5" || l.Origine != policy.OrigineCron {
		t.Fatalf("lancio dal trigger: %+v", l)
	}
	if l := lancioDelRun(context.Background(), model.WorkflowRun{}, "manual", ""); !reflect.DeepEqual(l, runctx.Lancio{}) {
		t.Fatalf("lancio sconosciuto: %+v", l)
	}
}
