package consegna

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/segreti"
)

// --- segreti ------------------------------------------------------------------

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// NomeVariabileValido dice se n ha la forma del nome di una variabile
// d'ambiente. Serve a fermare chi incolla il token al posto del nome.
func NomeVariabileValido(n string) bool { return nomeVariabile.MatchString(n) }

// Segreto legge il valore della variabile d'ambiente nome. campo e' il nome
// del campo di config, per un errore comprensibile. Il valore non compare
// mai negli errori; un valore con a capo si rifiuta, perche' finirebbe in
// un header HTTP.
func Segreto(campo, nome string) (string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" {
		return "", fmt.Errorf("%s mancante: indica il nome della variabile d'ambiente che contiene il segreto", campo)
	}
	if !NomeVariabileValido(nome) {
		return "", fmt.Errorf("%s deve essere il nome di una variabile d'ambiente, non il suo valore", campo)
	}
	v := strings.TrimSpace(os.Getenv(nome))
	if v == "" {
		return "", fmt.Errorf("variabile %s vuota o non autorizzata in PLUGIN_ENV_ALLOW (%s)", nome, campo)
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("la variabile %s contiene caratteri non ammessi (%s)", nome, campo)
	}
	return v, nil
}

// SegretoPer e' Segreto per un segreto che va all'host: la variabile deve
// essere legata a quell'host in PLUGIN_SECRET_HOSTS (plugins/segreti). Chi
// modifica il workflow sceglie la URL; senza il legame potrebbe mandare il
// segreto a un server suo.
func SegretoPer(campo, nome, host string) (string, error) {
	v, err := Segreto(campo, nome)
	if err != nil {
		return "", err
	}
	if err := segreti.Legato(strings.TrimSpace(nome), host); err != nil {
		return "", fmt.Errorf("%s: %w", campo, err)
	}
	return v, nil
}
