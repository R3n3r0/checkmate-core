package agent

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// strumentoAmmesso verifica un ID di allowed_tools.
func strumentoAmmesso(id string, manifestOf func(string) (plugincontract.Manifest, bool), per *Perimetro) (strumentoValido, error) {
	if id == "" || strings.ContainsAny(id, "*?") {
		return strumentoValido{}, fmt.Errorf("allowed_tools: %q non è un ID di plugin (niente caratteri jolly: elenca i plugin uno per uno)", id)
	}
	if id == ID {
		return strumentoValido{}, fmt.Errorf("allowed_tools: l'agente non può chiamare se stesso")
	}
	m, ok := manifestOf(id)
	if !ok {
		return strumentoValido{}, fmt.Errorf("allowed_tools: il plugin %q non è installato", id)
	}
	if m.Category == plugincontract.CategoryLLM {
		return strumentoValido{}, fmt.Errorf("allowed_tools: %q è un nodo llm; l'agente non chiama altri LLM (eviterebbe cicli e costi fuori controllo)", id)
	}
	if !categorieAmmesse[m.Category] {
		return strumentoValido{}, fmt.Errorf("allowed_tools: %q è di categoria %q; l'agente usa solo plugin scan, webappscan e healthcheck", id, m.Category)
	}
	schema, props, err := schemaStrumento(m.ConfigSchema, per.Descrizione())
	if err != nil {
		return strumentoValido{}, fmt.Errorf("allowed_tools: %q: %w", id, err)
	}
	bersaglio := false
	for _, p := range props {
		bersaglio = bersaglio || p.Bersaglio
	}
	if !bersaglio {
		return strumentoValido{}, fmt.Errorf("allowed_tools: %q non ha un parametro di destinazione riconoscibile (host, url, domain, target, ip...): l'agente non può verificarne il bersaglio", id)
	}
	return strumentoValido{PluginID: id, Manifest: m, Schema: schema, Props: props}, nil
}
