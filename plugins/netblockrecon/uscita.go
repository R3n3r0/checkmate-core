package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

// raccogliUsati scorre gli indirizzi in uso e ne ricava la lista degli IP, i
// nomi (PTR e SAN non wildcard) e i finding normalizzati.
func raccogliUsati(indirizzi []*indirizzo) (inUso []string, nomi map[string]bool, fs []plugincontract.Finding) {
	inUso = []string{}
	nomi = map[string]bool{}
	fs = []plugincontract.Finding{}
	for _, a := range indirizzi {
		if !a.inUso() {
			continue
		}
		inUso = append(inUso, a.IP.String())
		for _, n := range a.PTR {
			nomi[n] = true
		}
		if a.TLS != nil {
			for _, n := range a.TLS.Nomi {
				if !strings.HasPrefix(n, "*.") {
					nomi[n] = true
				}
			}
		}
		for _, s := range a.Semi {
			if f := findingDi(s, a); f.Normalize() {
				fs = append(fs, f)
			}
		}
	}
	return inUso, nomi, fs
}

// componiRighe conta gli indirizzi in uso per prefisso, lo scrive su ogni
// prefisso e ne costruisce la riga di uscita.
func componiRighe(prefissi []*prefisso, indirizzi []*indirizzo) []map[string]any {
	perPrefisso := map[string]int{}
	for _, a := range indirizzi {
		if a.inUso() {
			perPrefisso[a.Prefisso]++
		}
	}
	righe := make([]map[string]any, 0, len(prefissi))
	for _, p := range prefissi {
		p.InUso = perPrefisso[p.Pref.String()]
		righe = append(righe, rigaPrefisso(p))
	}
	return righe
}

// ordinaNomi ordina i nomi e tiene i primi maxNomi, con un avviso se ne sono
// stati scartati.
func ordinaNomi(nomi map[string]bool) (listaNomi []string, avviso string) {
	listaNomi = make([]string, 0, len(nomi))
	for n := range nomi {
		listaNomi = append(listaNomi, n)
	}
	sort.Strings(listaNomi)
	if len(listaNomi) > maxNomi {
		avviso = fmt.Sprintf("%d nomi, tenuti i primi %d in ordine alfabetico", len(listaNomi), maxNomi)
		listaNomi = listaNomi[:maxNomi]
	}
	return listaNomi, avviso
}

// componiResult costruisce la mappa "result" dell'uscita.
func componiResult(semiRes []map[string]any, prefissi []*prefisso, indirizzi []*indirizzo, inUso, listaNomi []string, snd *sonde, ripe *clientRIPE, rd *clientRDAP, avvisi []string, suggerimenti []map[string]any, fontiCloud []cloudranges.Fonte, sondare bool, errori []string) map[string]any {
	res := map[string]any{
		"seeds": semiRes, "prefixes": len(prefissi), "enumerated_ips": len(indirizzi), "ips_in_use": len(inUso),
		"names": len(listaNomi), "ptr_queries": snd.query, "tls_handshakes": snd.handshake,
		"ripestat_requests": ripe.richieste, "rdap_requests": rd.richieste, "warnings": nonNil(avvisi),
	}
	if suggerimenti != nil {
		res["suggestions"] = suggerimenti
	}
	if len(fontiCloud) > 0 {
		res["cloud_sources"] = fontiCloud
	}
	if !sondare {
		res["note"] = "ptr e tls_sans spenti: nessun indirizzo sondato, nessun finding"
	}
	if len(errori) > 0 {
		res["errors"] = errori
		res["error"] = "controllo incompleto: i finding non vengono emessi e restano aperti quelli del run precedente"
	}
	return res
}
