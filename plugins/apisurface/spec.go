package main

// Lettura delle specifiche OpenAPI 3.x e Swagger 2.0, senza librerie esterne:
// serve solo l'elenco delle operazioni, i securitySchemes, i requisiti di
// sicurezza e i server dichiarati. I $ref non si risolvono mai, ne' interni
// ne' esterni: un $ref esterno farebbe uscire il plugin verso un host scelto
// da chi pubblica la specifica (SSRF), e per le operazioni e la sicurezza non
// servono. yaml.v3 rifiuta da se' l'aliasing eccessivo (YAML bomb), e il corpo
// ha comunque un tetto.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// metodiHTTP sono le chiavi di un path item che sono operazioni, nell'ordine
// in cui si riportano.
var metodiHTTP = []string{"get", "head", "options", "post", "put", "patch", "delete", "trace"}

// Specifica e' cio' che di una specifica serve al plugin.
type Specifica struct {
	// Formato: openapi o swagger. Versione: quella dichiarata (3.0.3, 2.0).
	Formato  string
	Versione string
	Titolo   string
	VersAPI  string
	// Server sono le URL dichiarate (servers o host/basePath/schemes), cosi'
	// come scritte; le relative restano relative.
	Server []string
	// Schemi sono i securitySchemes (o securityDefinitions): nome -> tipo.
	Schemi map[string]string
	// Operazioni in ordine di path e di metodo.
	Operazioni []Operazione
	// Troncata: piu' operazioni di quelle lette.
	Troncata bool
	// BasePath di Swagger 2.0, "" per OpenAPI 3.
	BasePath string
}

// Operazione e' un'operazione dichiarata.
type Operazione struct {
	Metodo      string
	Path        string
	OperationID string
	// Sicurezza: i nomi degli schemi richiesti (un requisito per voce, gli
	// schemi in AND uniti da "+"). Vuota con Anonima vera = nessuna
	// autenticazione.
	Sicurezza []string
	// Anonima: l'operazione si puo' chiamare senza credenziali (nessun
	// requisito, o un requisito vuoto {} fra le alternative).
	Anonima bool
	// SenzaParametri: nessun parametro obbligatorio e nessun segmento
	// {variabile} nel path; e' la condizione per il probe.
	SenzaParametri bool
	Deprecata      bool
}

// LeggiSpecifica interpreta un documento JSON o YAML. Ritorna un errore se
// non e' una specifica OpenAPI o Swagger (una pagina HTML, un JSON qualunque).
func LeggiSpecifica(corpo []byte, maxOperazioni int) (*Specifica, error) {
	doc, err := decodifica(corpo)
	if err != nil {
		return nil, err
	}
	s := &Specifica{Schemi: map[string]string{}}
	switch {
	case stringa(doc["openapi"]) != "":
		s.Formato, s.Versione = "openapi", stringa(doc["openapi"])
		if !strings.HasPrefix(s.Versione, "3.") {
			return nil, fmt.Errorf("versione openapi %q non supportata", tronca(s.Versione, 20))
		}
	case stringa(doc["swagger"]) != "":
		s.Formato, s.Versione = "swagger", stringa(doc["swagger"])
		if s.Versione != "2.0" {
			return nil, fmt.Errorf("versione swagger %q non supportata", tronca(s.Versione, 20))
		}
	default:
		return nil, errors.New("non e' una specifica OpenAPI o Swagger")
	}
	if info, ok := doc["info"].(map[string]any); ok {
		s.Titolo = tronca(stringa(info["title"]), 200)
		s.VersAPI = tronca(stringa(info["version"]), 50)
	}

	if s.Formato == "openapi" {
		for _, v := range lista(doc["servers"]) {
			if m, ok := v.(map[string]any); ok {
				if u := strings.TrimSpace(stringa(m["url"])); u != "" && len(s.Server) < maxServer {
					s.Server = append(s.Server, tronca(u, maxLunghezzaURL))
				}
			}
		}
		if comp, ok := doc["components"].(map[string]any); ok {
			leggiSchemi(comp["securitySchemes"], s.Schemi)
		}
	} else {
		host := strings.TrimSpace(stringa(doc["host"]))
		s.BasePath = strings.TrimSpace(stringa(doc["basePath"]))
		schemi := []string{}
		for _, v := range lista(doc["schemes"]) {
			if x := strings.ToLower(stringa(v)); x == "http" || x == "https" {
				schemi = append(schemi, x)
			}
		}
		if host != "" {
			if len(schemi) == 0 {
				schemi = []string{"https"}
			}
			for _, sc := range schemi {
				if len(s.Server) < maxServer {
					s.Server = append(s.Server, tronca(sc+"://"+host+s.BasePath, maxLunghezzaURL))
				}
			}
		} else if s.BasePath != "" {
			s.Server = append(s.Server, tronca(s.BasePath, maxLunghezzaURL))
		}
		leggiSchemi(doc["securityDefinitions"], s.Schemi)
	}

	globale, haGlobale := requisiti(doc["security"])
	paths, _ := doc["paths"].(map[string]any)
	nomi := make([]string, 0, len(paths))
	for p := range paths {
		nomi = append(nomi, p)
	}
	sort.Strings(nomi)
	for _, p := range nomi {
		item, ok := paths[p].(map[string]any)
		if !ok || !strings.HasPrefix(p, "/") {
			continue
		}
		comuni := parametriObbligatori(item["parameters"])
		for _, m := range metodiHTTP {
			op, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			if len(s.Operazioni) >= maxOperazioni {
				s.Troncata = true
				break
			}
			sic, haSic := requisiti(op["security"])
			if !haSic {
				sic, haSic = globale, haGlobale
			}
			o := Operazione{
				Metodo: strings.ToUpper(m), Path: tronca(p, maxLunghezzaPath),
				OperationID: tronca(stringa(op["operationId"]), 120),
				Deprecata:   op["deprecated"] == true,
			}
			o.Anonima = !haSic
			for _, r := range sic {
				if r == "" {
					o.Anonima = true
					continue
				}
				o.Sicurezza = append(o.Sicurezza, r)
			}
			if len(o.Sicurezza) == 0 {
				o.Anonima = true
			}
			o.SenzaParametri = !strings.Contains(p, "{") && !comuni && !parametriObbligatori(op["parameters"]) && !corpoObbligatorio(op)
			s.Operazioni = append(s.Operazioni, o)
		}
	}
	return s, nil
}
