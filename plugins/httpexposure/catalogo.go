package main

// Catalogo e' la lista fissa dei controlli, nell'ordine in cui si riportano.
// Le voci sono ripartite per dominio in gruppi contigui e concatenate qui
// senza alterarne l'ordine: prima le esposizioni di sistema, poi quelle di
// dati, API e osservabilita'.
var Catalogo = append(append([]Controllo{}, catalogoSistema...), catalogoDatiEApi...)
