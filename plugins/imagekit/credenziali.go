package imagekit

import (
	"fmt"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/segreti"
)

// --- credenziali ---

// Credenziali sono i NOMI delle variabili d'ambiente con utente e password
// del registry, e il registry a cui possono andare.
type Credenziali struct {
	UsernameEnv string
	PasswordEnv string
	Registry    string
}

// Valida controlla i nomi e il registry. conImmagine dice se l'immagine e'
// scritta in configurazione: senza, il registry e' obbligatorio, perche' il
// riferimento arriva dai dati e non deve poter portare le credenziali a un
// registry qualunque.
func (c *Credenziali) Valida(conImmagine bool) error {
	for campo, nome := range map[string]string{"registry_username_env": c.UsernameEnv, "registry_password_env": c.PasswordEnv} {
		if nome != "" && !nomeVariabile.MatchString(nome) {
			return fmt.Errorf("%s deve essere il nome di una variabile d'ambiente, non il suo valore", campo)
		}
	}
	if (c.UsernameEnv == "") != (c.PasswordEnv == "") {
		return fmt.Errorf("registry_username_env e registry_password_env vanno indicati insieme")
	}
	c.Registry = strings.TrimSpace(c.Registry)
	if c.Registry != "" {
		if c.UsernameEnv == "" {
			return fmt.Errorf("registry vale solo con registry_username_env e registry_password_env")
		}
		if !RegistryValido.MatchString(c.Registry) {
			return fmt.Errorf("registry %q non valido: atteso host[:porta], es. ghcr.io", Tronca(c.Registry, 80))
		}
	}
	if c.UsernameEnv != "" && c.Registry == "" && !conImmagine {
		return fmt.Errorf("con le credenziali e l'immagine dal nodo a monte indica registry: le credenziali vanno solo a quel registry")
	}
	return nil
}

// Presenti dice se sono state indicate credenziali.
func (c Credenziali) Presenti() bool { return c.UsernameEnv != "" }

// ControllaRegistry ritorna un errore se ci sono credenziali e l'immagine
// non sta sul loro registry (registry, o quello dell'immagine in
// configurazione). Le credenziali vanno a ogni registry che lo strumento
// contatta: si usano solo se l'immagine sta li'.
func (c Credenziali) ControllaRegistry(immagineConfig string, ref Riferimento) error {
	if !c.Presenti() {
		return nil
	}
	atteso := RegistryNormalizzato(c.Registry)
	if c.Registry == "" {
		r, err := LeggiRiferimento(strings.TrimSpace(immagineConfig))
		if err != nil {
			return err
		}
		atteso = RegistryNormalizzato(r.Registry)
	}
	if RegistryNormalizzato(ref.Registry) != atteso {
		return fmt.Errorf("l'immagine %s non sta sul registry delle credenziali (%s): non analizzata, le credenziali non si inviano altrove", ref.Stringa(), atteso)
	}
	return nil
}

// Leggi legge utente e password dalle variabili indicate, che devono essere
// legate al registry in PLUGIN_SECRET_HOSTS. Gli errori citano il nome della
// variabile, mai il valore.
func (c Credenziali) Leggi(registry string) (string, string, error) {
	if !c.Presenti() {
		return "", "", nil
	}
	var v [2]string
	for i, x := range []struct{ campo, nome string }{
		{"registry_username_env", c.UsernameEnv},
		{"registry_password_env", c.PasswordEnv},
	} {
		if err := segreti.Legato(x.nome, registry); err != nil {
			return "", "", fmt.Errorf("%s: %w", x.campo, err)
		}
		s := strings.TrimSpace(os.Getenv(x.nome))
		if s == "" {
			return "", "", fmt.Errorf("la variabile d'ambiente %q indicata in %s e' vuota o non impostata (va elencata anche in PLUGIN_ENV_ALLOW)", x.nome, x.campo)
		}
		if strings.ContainsAny(s, "\r\n\x00") || len(s) > 4096 {
			return "", "", fmt.Errorf("la variabile d'ambiente %q indicata in %s non contiene una credenziale valida", x.nome, x.campo)
		}
		v[i] = s
	}
	return v[0], v[1], nil
}
