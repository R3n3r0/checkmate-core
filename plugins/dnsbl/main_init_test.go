package main

import "go-va-continous-scanner/plugins/enrich"

// I test usano indirizzi di documentazione (192.0.2.x, 203.0.113.x) come IP
// pubblici finti verso server di prova.
func init() { enrich.PermettiDocumentazione = true }
