package policy

import (
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestBersagliConfronto: nomi esatti, *.dominio (non il dominio stesso),
// indirizzi anche IPv4-mapped, reti, e CIDR nel campo contro una rete o un
// indirizzo dell'ambito. Sul testo, senza DNS.
func TestBersagliConfronto(t *testing.T) {
	i := Nuovo(ambito(t, "db:1", "a", "esatto.example", "*.web.example", "192.0.2.10", "10.1.0.0/16", "2001:db8::/112")).
		ConModalita(map[string]Modalita{"a": ModalitaApplica})
	casi := map[string]bool{
		"esatto.example":       true,
		"ESATTO.example.":      true,
		"sotto.esatto.example": false,
		"a.web.example":        true,
		"a.b.web.example":      true,
		"web.example":          false, // *.dominio non include il dominio
		"xweb.example":         false,
		"192.0.2.10":           true,
		"::ffff:192.0.2.10":    true,
		"192.0.2.11":           false,
		"10.1.200.3":           true,
		"::ffff:10.1.0.1":      true,
		"10.2.0.1":             false,
		"10.1.0.0/24":          true,  // rete dentro la rete dell'ambito
		"10.1.0.0/16":          true,  // la stessa rete
		"10.0.0.0/8":           false, // più ampia
		"::ffff:10.1.2.0/120":  true,  // rete IPv4-mapped
		"192.0.2.10/32":        true,  // un indirizzo come rete
		"192.0.2.0/24":         false, // la rete intorno a un indirizzo no
		"2001:db8::5":          true,
		"2001:db8::1:5":        false,
		"2001:db8::/120":       true,
		"169.254.169.254":      false,
		"10.1.0.0/zz":          false,
		"a.web.example:443":    true, // NormalizzaBersagli toglie la porta
	}
	for b, atteso := range casi {
		d := i.Decidi(privata("a", b))
		if got := d.Esito == EsitoConsenti; got != atteso {
			t.Errorf("%q: esito %s (%s), atteso dentro=%v", b, d.Esito, d.Motivo, atteso)
		}
	}
	// Un nome non autorizza l'indirizzo in cui si risolve, e viceversa.
	j := Nuovo(ambito(t, "db:1", "a", "localhost")).ConModalita(map[string]Modalita{"a": ModalitaApplica})
	if d := j.Decidi(privata("a", "127.0.0.1")); d.Esito != EsitoNega {
		t.Fatalf("nessun DNS: %+v", d)
	}
}

// TestBersagliIncompleti: una raccolta incompleta non si può dire dentro gli
// ambiti; il motivo elenca al massimo 5 bersagli fuori, in ordine.
func TestBersagliIncompleti(t *testing.T) {
	i := Nuovo(ambito(t, "db:1", "a", "10.0.0.0/24")).ConModalita(map[string]Modalita{"a": ModalitaApplica, "r": ModalitaRegistra})
	r := privata("a", "10.0.0.1")
	r.BersagliIncompleti = true
	d := i.Decidi(r)
	if d.Esito != EsitoNega || d.Motivo != "troppi bersagli per verificarli tutti (oltre 1000): dividi l'ingresso" {
		t.Fatalf("incompleti: %+v", d)
	}
	r.WorkflowTeam = "r"
	if d := i.Decidi(r); d.Esito != EsitoConsenti || !d.SoloRegistra || !strings.Contains(d.Motivo, "troppi bersagli") {
		t.Fatalf("incompleti in registra: %+v", d)
	}

	fuori := []string{"h9.example", "h3.example", "h1.example", "h7.example", "h5.example", "h2.example", "h8.example"}
	r = privata("a", append([]string{"10.0.0.2"}, fuori...)...)
	r.BersagliIncompleti = true
	d = i.Decidi(r)
	want := `i bersagli h1.example, h2.example, h3.example, h5.example, h7.example (e altri 2) non sono negli ambiti autorizzati del team "a"; troppi bersagli per verificarli tutti (oltre 1000): dividi l'ingresso`
	if d.Esito != EsitoNega || d.Motivo != want {
		t.Fatalf("motivo:\n%s\natteso:\n%s", d.Motivo, want)
	}
	// Esattamente 5: nessun "e altri".
	if d := i.Decidi(privata("a", fuori[:5]...)); strings.Contains(d.Motivo, "altri") || strings.Count(d.Motivo, ".example") != 5 {
		t.Fatalf("cinque: %q", d.Motivo)
	}
}

// TestBersagliDeterminismo: la stessa richiesta dà la stessa decisione
// qualunque sia l'ordine delle regole, dei bersagli e degli effetti.
func TestBersagliDeterminismo(t *testing.T) {
	regole := []Regola{
		ambito(t, "db:1", "a", "10.0.0.0/24"),
		ambito(t, "db:2", "*", "*.example"+".org"),
		ambito(t, "db:3", "b", "x.example"),
		{ID: "db:4", Team: "b", Origine: OrigineDB, Effetti: []string{"secrets"}, Esito: EsitoNega},
	}
	modi := map[string]Modalita{"a": ModalitaApplica, "*": ModalitaRegistra}
	bersagli := []string{"10.0.0.1", "w.example.org", "fuori1.example", "fuori2.example", "10.9.9.9", "x.example"}
	effetti := []string{"net:public", "net:private", "intrusive"}
	var prima []Decisione
	rnd := rand.New(rand.NewSource(1))
	for giro := range 50 {
		rr := slices.Clone(regole)
		rnd.Shuffle(len(rr), func(a, b int) { rr[a], rr[b] = rr[b], rr[a] })
		bb := slices.Clone(bersagli)
		rnd.Shuffle(len(bb), func(a, b int) { bb[a], bb[b] = bb[b], bb[a] })
		ee := slices.Clone(effetti)
		rnd.Shuffle(len(ee), func(a, b int) { ee[a], ee[b] = ee[b], ee[a] })
		i := Nuovo(rr...).ConModalita(modi)
		var adesso []Decisione
		for _, team := range []string{"a", "b", "c"} {
			// I bersagli non passano da NormalizzaBersagli: Decidi non deve
			// dipendere dal loro ordine.
			adesso = append(adesso, i.Decidi(Richiesta{WorkflowTeam: team, Effetti: ee, Bersagli: bb}))
		}
		if giro == 0 {
			prima = adesso
			continue
		}
		// Netguard è un puntatore: reflect.DeepEqual confronta le voci.
		if !reflect.DeepEqual(prima, adesso) {
			t.Fatalf("giro %d: %v, prima %v", giro, adesso, prima)
		}
	}
	if prima[0].Esito != EsitoNega || prima[1].Esito != EsitoConsenti || !prima[1].SoloRegistra || !prima[2].SoloRegistra {
		t.Fatalf("decisioni: %+v", prima)
	}
}

// TestModalitaNonLette: con le modalità non lette dal DB un nodo che il
// controllo guarderebbe parte, ma la decisione lo dice; gli altri restano in
// compatibilità, e le regole nega valgono come sempre.
func TestModalitaNonLette(t *testing.T) {
	i := Unisci(DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "S@b"})), ModalitaNonLette())
	if d := i.Decidi(privata("a", "x.example")); d.Esito != EsitoConsenti || !d.SoloRegistra || d.Regola != "bersagli:a" || !strings.Contains(d.Motivo, "non sono state lette") {
		t.Fatalf("non lette: %+v", d)
	}
	if d := i.Decidi(privata("", "x.example")); d.Regola != RegolaCompatibilita {
		t.Fatalf("comune: %+v", d)
	}
	r := privata("a")
	r.Segreti = []string{"S"}
	if d := i.Decidi(r); d.Esito != EsitoNega {
		t.Fatalf("nega: %+v", d)
	}
}

// TestEquivalenzaConAmbiti: le regole di PLUGIN_SECRET_TEAMS danno gli
// stessi esiti di prima anche unite ad ambiti e modalità, per i plugin che
// il controllo dei bersagli non guarda (o per i team in off).
func TestEquivalenzaConAmbiti(t *testing.T) {
	db := Nuovo(ambito(t, "db:1", "*", "x.example")).ConModalita(map[string]Modalita{"applicato": ModalitaApplica})
	for _, lista := range listeDiProva {
		env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: lista}))
		u := Unisci(env, db)
		for _, team := range []string{"", "a", "b", "web", "ops"} {
			for _, nomi := range [][]string{nil, {"NETBOX_A"}, {"CONDIVISO", "SHODAN"}, {"B", "C"}} {
				r := Richiesta{WorkflowTeam: team, Segreti: nomi, Effetti: []string{"net:private"}, Bersagli: []string{"fuori.example"}}
				a, b := env.Decidi(r), u.Decidi(r)
				if a != b {
					t.Fatalf("lista %q team %q segreti %v: %+v, con gli ambiti %+v", lista, team, nomi, a, b)
				}
			}
		}
	}
}

// Una richiesta con valori ambigui non è dentro gli ambiti: in applica si
// nega e il motivo li elenca, in registra parte con SoloRegistra.
func TestBersagliAmbigui(t *testing.T) {
	regole := []Regola{ambito(t, "db:1", "a", "ok.example.com")}
	r := privata("a", "ok.example.com")
	r.BersagliAmbigui = []string{`"ok.example.com:1@evil.com" (url)`}
	d := Nuovo(regole...).ConModalita(map[string]Modalita{"a": ModalitaApplica}).Decidi(r)
	if d.Esito != EsitoNega || d.Regola != "bersagli:a" || !strings.Contains(d.Motivo, `in modo univoco`) || !strings.Contains(d.Motivo, `"ok.example.com:1@evil.com" (url)`) {
		t.Fatalf("applica: %+v", d)
	}
	d = Nuovo(regole...).ConModalita(map[string]Modalita{"a": ModalitaRegistra}).Decidi(r)
	if d.Esito != EsitoConsenti || !d.SoloRegistra || !strings.HasPrefix(d.Motivo, "solo registra: avrebbe negato: valori che non indicano") {
		t.Fatalf("registra: %+v", d)
	}
}
