package policy

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Il vocabolario unisce le tre liste che c'erano prima: chiaviBersaglio
// dell'agente, paroleBersaglio di nlbuilder (la parte di rete) e campiHost
// del flow. Le due letture di oggi restano diverse:
//
//   - stretta (CampoBersaglio, l'agente): il nome intero, o l'ultima parola
//     dopo "_" o "-", decide che un argomento va confrontato col perimetro.
//     Un falso positivo fa rifiutare una tool call;
//   - larga (CampoForseBersaglio, nlbuilder): basta una parola del nome, e
//     il valore deve comparire nella richiesta. Un falso positivo fa
//     scartare una bozza.
//
// Per questo ogni parola dice in quale lettura vale.

// uso dice in quali letture una parola indica un bersaglio.
type uso uint8

const (
	stretto uso = 1 << iota
	largo
	entrambi = stretto | largo
)

// paroleRete sono le parole dei nomi di campo che indicano un host, un
// indirizzo, una URL o una rete.
var paroleRete = map[string]uso{
	// Comuni alle due letture di prima.
	"host": entrambi, "hosts": entrambi, "hostname": entrambi, "hostnames": entrambi,
	"url": entrambi, "urls": entrambi, "uri": entrambi,
	"domain": entrambi, "domains": entrambi,
	"target": entrambi, "targets": entrambi,
	"ip": entrambi, "ips": entrambi, "address": entrambi, "addresses": entrambi,
	"server": entrambi, "servers": entrambi,
	"endpoint": entrambi, "endpoints": entrambi,

	// Di nlbuilder, ora anche nella lettura stretta. Fra gli scan, i web
	// scan e gli healthcheck solo site di js-secrets ne usa una, ed è una
	// URL (l'origine del sito): confrontarla col perimetro è corretto.
	"cidr": entrambi, "cidrs": entrambi,
	"zone": entrambi, "zones": entrambi,
	"network": entrambi, "networks": entrambi,
	"subnet": entrambi, "subnets": entrambi,
	"site": entrambi, "sites": entrambi,
	"seed": entrambi, "seeds": entrambi,

	// Solo nella lettura stretta, come nell'agente. Nella larga
	// cambierebbero le bozze accettate: asset è anche un'etichetta
	// (containerscan, iacscan, sbom-*), resolver e sni hanno spesso un
	// valore che la richiesta non nomina (1.1.1.1, un default).
	"uris": stretto, "addr": stretto,
	"resolver": stretto, "resolvers": stretto, "sni": stretto,
	"asset": stretto, "assets": stretto,

	// Solo nella lettura stretta: i riferimenti alle immagini e i registry
	// dei plugin net:private (containerscan, imagetrust, sbom-generate,
	// registry-audit), che si collegano al registry. Si leggono con il loro
	// tipo (TipoDelCampo).
	"image": stretto, "images": stretto,
	"registry": stretto, "registries": stretto,
}

// tipiDelleParole sono le parole del vocabolario che danno al campo un tipo
// diverso da TipoHost.
var tipiDelleParole = map[string]string{
	"image": TipoImmagine, "images": TipoImmagine,
	"registry": TipoRegistry, "registries": TipoRegistry,
}

// TipoDelCampo è il tipo di bersaglio (BersaglioDi) di un campo riconosciuto
// dal nome, nella lettura stretta: TipoImmagine per image e *_image,
// TipoRegistry per registry e *_registry, altrimenti TipoHost. Un x-target
// nello schema vince sul nome.
func TipoDelCampo(nome string) string {
	k := strings.ToLower(nome)
	if i := strings.LastIndexAny(k, "_-"); i >= 0 && paroleRete[k]&stretto == 0 {
		k = k[i+1:]
	}
	if t, ok := tipiDelleParole[k]; ok {
		return t
	}
	return TipoHost
}

// paroleDestinatario sono le parole dei nomi di campo che indicano a chi va
// un messaggio: non un host da scansionare, ma un posto dove finiscono i
// dati. Valgono solo nella lettura larga.
var paroleDestinatario = map[string]bool{
	"to": true, "cc": true, "recipients": true, "email": true, "emails": true,
}

// CampiDato sono i campi degli oggetti in ingresso da cui l'engine legge gli
// host: asset dei finding, host e ip delle righe di inventario, target delle
// scansioni. Per i metadati degli asset il confronto è esatto; il controllo
// dei bersagli (services/policy/nodo) li confronta senza maiuscole e vi
// aggiunge CampiIngresso e i campi indicati dai *_path della config.
var CampiDato = []string{"asset", "host", "ip", "target", "hostname"}

// CampiIngresso sono i campi degli oggetti in ingresso che il controllo dei
// bersagli legge oltre a CampiDato: quelli che i plugin web e di rete
// leggono per default (url di js-secrets, address e addr delle righe di
// inventario, repo_url di repo-scan in source, subdomains delle liste di
// nomi). Non ci sono name e domain, che pure qualche plugin legge
// dall'ingresso (subtakeover, adldapaudit): name è il nome di pacchetti,
// prodotti e regole in decine di uscite, domain quello dei domini degli IOC
// e delle vittime nelle fonti di threat intel e dei domini AD di una sola
// etichetta, e darebbero bersagli fuori ambito o ambigui a nodi che non vi
// si collegano. Li coprirà netguard, alla connessione.
var CampiIngresso = []string{"url", "urls", "address", "addr", "repo_url", "subdomains"}

// parolaCampo è una parola del nome di un campo, già in minuscolo.
var parolaCampo = regexp.MustCompile(`[a-z0-9]+`)

// CampoBersaglio dice se il campo nome indica un bersaglio nella lettura
// stretta: il nome minuscolo, o la sua ultima parola dopo "_" o "-"
// (smtp_host, base_url, target_ip...), è nel vocabolario.
func CampoBersaglio(nome string) bool {
	k := strings.ToLower(nome)
	if paroleRete[k]&stretto != 0 {
		return true
	}
	if i := strings.LastIndexAny(k, "_-"); i >= 0 {
		return paroleRete[k[i+1:]]&stretto != 0
	}
	return false
}

// CampoForseBersaglio dice se il campo nome indica un bersaglio nella
// lettura larga: una qualunque sua parola è nel vocabolario.
func CampoForseBersaglio(nome string) bool {
	for _, p := range parolaCampo.FindAllString(strings.ToLower(nome), -1) {
		if paroleRete[p]&largo != 0 {
			return true
		}
	}
	return false
}

// CampoDestinatario dice se il campo nome indica un destinatario: una
// qualunque sua parola è fra quelle dei destinatari (to, cc, email...).
func CampoDestinatario(nome string) bool {
	for _, p := range parolaCampo.FindAllString(strings.ToLower(nome), -1) {
		if paroleDestinatario[p] {
			return true
		}
	}
	return false
}

// proprietaSchema è la parte di uno schema JSON che serve a trovare le
// annotazioni x-target.
type proprietaSchema struct {
	Target     string                     `json:"x-target"`
	Items      *proprietaSchema           `json:"items"`
	Properties map[string]proprietaSchema `json:"properties"`
}

// CampiDichiarati ritorna i campi del ConfigSchema annotati con "x-target"
// e il tipo di bersaglio che dichiarano (uno di TipiBersaglio; un tipo
// sconosciuto BersaglioDi lo legge come TipoHost). Si cercano anche dentro items e nelle properties annidate; la
// chiave è il nome del campo, e un x-target sugli items vale per il campo
// che li contiene. Se due campi annidati hanno lo stesso nome vale il primo
// che si incontra scendendo nello schema, con le chiavi in ordine
// alfabetico. Uno schema non valido non ne ha.
func CampiDichiarati(schema json.RawMessage) map[string]string {
	var radice proprietaSchema
	if len(schema) == 0 || json.Unmarshal(schema, &radice) != nil {
		return nil
	}
	out := map[string]string{}
	var visita func(nome string, p proprietaSchema)
	visita = func(nome string, p proprietaSchema) {
		if t := strings.TrimSpace(p.Target); t != "" && nome != "" {
			if _, visto := out[nome]; !visto {
				out[nome] = t
			}
		}
		if p.Items != nil {
			visita(nome, *p.Items)
		}
		chiavi := make([]string, 0, len(p.Properties))
		for k := range p.Properties {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		for _, k := range chiavi {
			visita(k, p.Properties[k])
		}
	}
	visita("", radice)
	return out
}
