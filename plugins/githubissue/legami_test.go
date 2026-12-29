package main

import (
	"os"
	"testing"
)

// I test mandano i segreti a server di prova e a host di esempio: le loro
// variabili si legano a qualunque host in PLUGIN_SECRET_HOSTS, cosi' i test
// esistenti provano il resto del plugin come prima. Il rifiuto di un
// segreto senza legame ha i suoi test (TestSegretoSenzaLegame*), che
// sovrascrivono la variabile.
func TestMain(m *testing.M) {
	os.Setenv("PLUGIN_SECRET_HOSTS", "GHE_ISSUE_TOKEN@*,GITHUB_ISSUE_TOKEN@*")
	os.Exit(m.Run())
}
