package policy

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Le tre liste come erano prima di services/policy, copiate dai chiamanti:
// i test fissano che il vocabolario unito dia la stessa classificazione, a
// parte le parole aggiunte alla lettura stretta.

// Da services/agent/args.go.
var vecchieChiaviBersaglio = map[string]bool{
	"host": true, "hosts": true, "hostname": true, "hostnames": true,
	"url": true, "urls": true, "uri": true, "uris": true,
	"domain": true, "domains": true,
	"target": true, "targets": true,
	"ip": true, "ips": true, "address": true, "addresses": true, "addr": true,
	"server": true, "servers": true, "resolver": true, "resolvers": true,
	"endpoint": true, "endpoints": true, "sni": true,
	"asset": true, "assets": true,
}

func vecchioIsChiaveBersaglio(k string) bool {
	k = strings.ToLower(k)
	if vecchieChiaviBersaglio[k] {
		return true
	}
	if i := strings.LastIndexAny(k, "_-"); i >= 0 {
		return vecchieChiaviBersaglio[k[i+1:]]
	}
	return false
}

// Da services/nlbuilder/controlli.go.
var vecchieParoleBersaglio = map[string]bool{
	"target": true, "targets": true, "host": true, "hosts": true, "hostname": true, "hostnames": true,
	"domain": true, "domains": true, "url": true, "urls": true, "uri": true, "cidr": true, "cidrs": true,
	"ip": true, "ips": true, "address": true, "addresses": true, "endpoint": true, "endpoints": true,
	"server": true, "servers": true, "zone": true, "zones": true, "network": true, "networks": true,
	"subnet": true, "subnets": true, "site": true, "sites": true, "seed": true, "seeds": true,
	"to": true, "cc": true, "recipients": true, "email": true, "emails": true,
}

var vecchiaParolaCampo = regexp.MustCompile(`[a-z0-9]+`)

// vecchioNlbuilder è il ramo di controllo.campo che decide inBersaglio.
func vecchioNlbuilder(k string) bool {
	nome := strings.ToLower(k)
	for _, p := range vecchiaParolaCampo.FindAllString(strings.ReplaceAll(strings.ReplaceAll(nome, "api_key", "apikey"), "private_key", "privatekey"), -1) {
		if vecchieParoleBersaglio[p] {
			return true
		}
	}
	return false
}

// Da services/flow/stato.go.
var vecchiCampiHost = []string{"asset", "host", "ip", "target", "hostname"}

// aggiunteStrette sono le parole che la lettura stretta riconosce ora e
// l'agente prima no.
var aggiunteStrette = map[string]bool{
	"cidr": true, "cidrs": true, "zone": true, "zones": true, "network": true, "networks": true,
	"subnet": true, "subnets": true, "site": true, "sites": true, "seed": true, "seeds": true,
}

// nomiDiProva sono tutte le parole delle tre liste, da sole, come suffisso,
// come prefisso e in mezzo, più qualche nome dei plugin.
func nomiDiProva() []string {
	parole := map[string]bool{}
	for k := range vecchieChiaviBersaglio {
		parole[k] = true
	}
	for k := range vecchieParoleBersaglio {
		parole[k] = true
	}
	for _, k := range vecchiCampiHost {
		parole[k] = true
	}
	var out []string
	for _, p := range slices.Sorted(maps.Keys(parole)) {
		out = append(out, p, strings.ToUpper(p), "smtp_"+p, "base-"+p, p+"_path", p+"_env", "x_"+p+"_y", "max"+p, p+"s2")
	}
	return append(out,
		"", "_", "-", "base_url", "target_ip", "smtp_host", "dns-zone", "seed_urls", "max_assets", "asset_digest",
		"group_by_asset", "timezone", "sitemap", "api_key", "private_key_env", "cdn_allowlist", "to_emails",
		"Host", "BASE_URL", "ports", "timeout_ms", "probes", "host_path", "subnet-mask", "site_name",
	)
}

func TestCampoBersaglioComeAgente(t *testing.T) {
	for _, n := range nomiDiProva() {
		prima, ora := vecchioIsChiaveBersaglio(n), CampoBersaglio(n)
		if prima == ora {
			continue
		}
		k := strings.ToLower(n)
		if i := strings.LastIndexAny(k, "_-"); i >= 0 && !aggiunteStrette[k] {
			k = k[i+1:]
		}
		if !prima && ora && aggiunteStrette[k] {
			continue // l'unico cambio ammesso
		}
		t.Errorf("CampoBersaglio(%q) = %v, prima %v", n, ora, prima)
	}
	// Le aggiunte, una per una.
	for p := range aggiunteStrette {
		if !CampoBersaglio(p) || !CampoBersaglio("scan_"+p) {
			t.Errorf("%s dovrebbe essere un bersaglio nella lettura stretta", p)
		}
	}
	// I destinatari non sono bersagli di rete.
	for _, p := range []string{"to", "cc", "recipients", "email", "emails", "smtp_to"} {
		if CampoBersaglio(p) {
			t.Errorf("%s non è un bersaglio nella lettura stretta", p)
		}
	}
}

func TestCampoForseBersaglioComeNlbuilder(t *testing.T) {
	for _, n := range nomiDiProva() {
		prima := vecchioNlbuilder(n)
		ora := CampoForseBersaglio(n) || CampoDestinatario(n)
		if prima != ora {
			t.Errorf("%q: CampoForseBersaglio||CampoDestinatario = %v, prima %v", n, ora, prima)
		}
	}
	// Le parole solo dell'agente restano fuori dalla lettura larga.
	for _, p := range []string{"asset", "assets", "resolver", "resolvers", "sni", "addr", "uris", "max_assets"} {
		if CampoForseBersaglio(p) {
			t.Errorf("%s non deve entrare nella lettura larga", p)
		}
	}
	for _, c := range []struct {
		nome       string
		rete, dest bool
	}{
		{"to", false, true}, {"cc_list", false, true}, {"email", false, true}, {"recipients", false, true},
		{"base_url", true, false}, {"target-cidrs", true, false}, {"notify_emails", false, true}, {"porte", false, false},
	} {
		if CampoForseBersaglio(c.nome) != c.rete || CampoDestinatario(c.nome) != c.dest {
			t.Errorf("%s: rete %v dest %v, atteso %v %v", c.nome, CampoForseBersaglio(c.nome), CampoDestinatario(c.nome), c.rete, c.dest)
		}
	}
}

func TestCampiDatoComeFlow(t *testing.T) {
	if !slices.Equal(CampiDato, vecchiCampiHost) {
		t.Fatalf("CampiDato = %v, prima %v", CampiDato, vecchiCampiHost)
	}
	// Ogni campo dato è anche un bersaglio nella lettura stretta.
	for _, c := range CampiDato {
		if !CampoBersaglio(c) {
			t.Errorf("%s dovrebbe essere un bersaglio", c)
		}
	}
}

func TestCampiDichiarati(t *testing.T) {
	schema := json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","x-target":"host"},
    "cidrs":{"type":"array","items":{"type":"string"},"x-target":"cidr"},
    "urls":{"type":"array","items":{"type":"string","x-target":"url"}},
    "ports":{"type":"array","items":{"type":"integer"}},
    "smtp":{"type":"object","properties":{"to":{"type":"string","x-target":"email"},"server":{"type":"string","x-target":" host "}}},
    "sources":{"type":"array","items":{"type":"object","properties":{"base_url":{"type":"string","x-target":"url"},"name":{"type":"string"}}}},
    "label":{"type":"string","x-target":""}
  }
}`)
	got := CampiDichiarati(schema)
	want := map[string]string{"host": "host", "cidrs": "cidr", "urls": "url", "to": "email", "server": "host", "base_url": "url"}
	if !maps.Equal(got, want) {
		t.Fatalf("CampiDichiarati = %v, atteso %v", got, want)
	}
	for _, s := range []string{"", "null", "{", `{"properties":{"host":{"type":"string"}}}`} {
		if got := CampiDichiarati(json.RawMessage(s)); len(got) != 0 {
			t.Errorf("CampiDichiarati(%s) = %v, atteso vuoto", s, got)
		}
	}
}
