// Package plugincontract definisce il contratto tra l'host e i plugin.
//
// È volutamente "transport-agnostic": gli stessi tipi vengono usati sia quando
// un plugin viene caricato come libreria nativa (.so, in-process) sia quando
// viene eseguito come processo isolato che comunica via stdio (o, in futuro,
// gRPC). Cambiare il transport non deve richiedere di modificare i plugin.
//
// IMPORTANTE: questo package deve dipendere SOLO dalla standard library. Ogni
// dipendenza aggiunta qui diventa parte dell'ABI condivisa tra host e plugin
// `.so`, e una differenza di versione impedisce il caricamento del plugin.
package plugincontract

import (
	"context"
)

// APIVersion è la versione del contratto. L'host rifiuta di caricare un plugin
// il cui Manifest dichiara una APIVersion diversa: è la prima linea di difesa
// contro incompatibilità di ABI/protocollo.
const APIVersion = 1

// Plugin è l'interfaccia che ogni plugin deve implementare. È l'unico punto di
// contatto logico con l'host, indipendentemente dal runtime (.so o subprocess).
type Plugin interface {
	// Manifest descrive il plugin: come si chiama, cosa consuma/produce e come
	// la GUI deve renderizzarne config e risultati. Deve essere deterministico
	// e privo di effetti collaterali.
	Manifest() Manifest

	// Execute esegue il plugin con la config e i dati in ingresso e ritorna il
	// risultato. Deve rispettare la cancellazione via ctx.
	Execute(ctx context.Context, in Input) (Output, error)
}
