// Package enrich e' la libreria comune dei plugin di arricchimento e threat
// intelligence (kev-check, epss-score, exploit-intel, dnsbl-check, asn-lookup,
// threat-intel, greynoise, shodan-host). Non e' un plugin.
//
// # Ingresso, uscita e proprieta' dei finding
//
// I plugin di arricchimento ricevono sulla porta "findings" la lista dei
// finding di un nodo a monte (cve-lookup, nmap-scan...) e la rimettono
// sull'uscita "findings" INTERA: i finding che l'intel riguarda escono con la
// stessa terna (asset, kind, key), quindi con la stessa impronta, la gravita'
// alzata se serve (mai abbassata) e l'intel aggiunta in evidence e
// references; gli altri escono invariati.
//
// Perche' passare tutto e non solo i finding toccati: l'host considera un
// nodo che emette "findings" come un nodo che "ha guardato", e risolve i
// finding di cui e' proprietario (l'ultimo nodo che li ha prodotti con la
// gravita' piu' alta) se non li riporta. Passare tutto rende l'insieme dei
// finding dell'arricchitore uguale a quello del nodo a monte: un finding
// manca all'uscita dell'arricchitore solo se manca a quella del nodo a monte.
// La proprieta' passa all'arricchitore solo quando alza la gravita' (a
// parita' l'host tiene la versione del nodo eseguito prima, cioe' quello a
// monte) e non cambia l'esito della risoluzione. Le catene si compongono:
// cve-lookup -> kev-check -> epss-score -> notify vede tutti i finding.
//
// La regola che lo rende sicuro: l'uscita "findings" esiste SOLO se
//   - la porta d'ingresso "findings" ha portato un valore (il nodo a monte ha
//     guardato: i plugin non emettono "findings" se il controllo non e'
//     avvenuto, e senza quel valore la porta non spara), oppure il plugin ha
//     ricevuto asset da controllare per conto proprio;
//   - e la fonte di intel ha risposto per TUTTI gli elementi da controllare.
//
// Se la fonte non risponde (anche solo in parte) l'uscita "findings" manca,
// l'host non risolve nulla, e i finding in ingresso escono invariati sulla
// porta "unchecked", da collegare se si vuole che i nodi a valle li ricevano
// comunque.
package enrich

import (
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Nomi delle porte comuni.
const (
	// PortaFindings e' l'ingresso e l'uscita dei finding (FindingsPort).
	PortaFindings = plugincontract.FindingsPort
	// PortaAsset e' l'ingresso degli asset per i plugin che li accettano.
	PortaAsset = "assets"
	// PortaToccati ha solo i finding che il nodo ha arricchito o prodotto.
	// Non si chiama "findings": l'host non la raccoglie.
	PortaToccati = "matched"
	// PortaNonControllati ha i finding in ingresso, invariati, quando la
	// fonte non ha risposto e "findings" manca.
	PortaNonControllati = "unchecked"
	// PortaRisultato e' la tabella del nodo.
	PortaRisultato = "result"
	// PortaSommario ha conteggi, avvisi e stato della fonte.
	PortaSommario = "summary"
)

// MaxFindingsIngresso e' il tetto ai finding in ingresso: lo stesso numero
// massimo di finding distinti che l'host salva per run.
const MaxFindingsIngresso = 10000

// MaxRiferimenti e' il numero massimo di references di un finding arricchito.
const MaxRiferimenti = 15

// TimeoutMassimo e' il tetto dei timeout di tutti i plugin di arricchimento.
const TimeoutMassimo = 2 * time.Minute
