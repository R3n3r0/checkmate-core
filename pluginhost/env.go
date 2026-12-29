package pluginhost

import (
	"os"
	"strings"
)

// Un plugin non eredita l'ambiente dell'host. L'host ha nell'ambiente le
// credenziali del database, dello storage e dei provider LLM (anche quelle
// lette da .env): passarle a ogni plugin vorrebbe dire consegnarle a qualunque
// binario non fidato installato a runtime.
//
// Il plugin riceve solo baseEnv più le variabili che l'operatore autorizza
// esplicitamente in PLUGIN_ENV_ALLOW: nomi separati da virgola, con "*" finale
// per un prefisso (es. "NOTIFY_*,ANTHROPIC_API_KEY").

// envAllowVar è la variabile con cui l'operatore autorizza altre variabili.
const envAllowVar = "PLUGIN_ENV_ALLOW"

// baseEnv sono le variabili innocue che servono al funzionamento di base:
// risoluzione dei comandi, locale, fuso orario, directory temporanea. C'e'
// anche PLUGIN_SECRET_HOSTS (plugins/segreti): sono i legami segreto-host
// decisi dall'operatore, solo nomi e host, e ogni plugin che legge un
// segreto deve vederli.
var baseEnv = []string{"PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "PLUGIN_SECRET_HOSTS"}

// pluginEnv costruisce l'ambiente del plugin a partire da quello dell'host.
func pluginEnv() []string {
	return filterEnv(os.Environ(), append(append([]string{}, baseEnv...), parseAllow(os.Getenv(envAllowVar))...))
}

func parseAllow(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// filterEnv tiene le voci KEY=VALUE il cui nome è in allow, esatto o per
// prefisso ("NOTIFY_*").
func filterEnv(env, allow []string) []string {
	out := []string{}
	for _, kv := range env {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		for _, a := range allow {
			if prefix, isPrefix := strings.CutSuffix(a, "*"); isPrefix {
				if prefix != "" && strings.HasPrefix(name, prefix) {
					out = append(out, kv)
					break
				}
			} else if name == a {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}
