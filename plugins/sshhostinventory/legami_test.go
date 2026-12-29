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
	os.Setenv("PLUGIN_SECRET_HOSTS", "INVENTORY_SSH_KEY@*,INVENTORY_SSH_PASSWORD@*,T_PW@*,T_SSH_PW@*,T_VUOTA@*")
	os.Exit(m.Run())
}
