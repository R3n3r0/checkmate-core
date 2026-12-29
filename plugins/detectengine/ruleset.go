package detectengine

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

// VersioneRuleset cambia quando cambia una regola embedded: va nelle prove di
// un esito, cosi' un finding che compare o sparisce si spiega con il ruleset.
const VersioneRuleset = "2026.12.5"

//go:embed ruleset.json
var rulesetJSON []byte

var (
	builtinOnce sync.Once
	builtin     *Motore
	builtinErr  error
)

// Builtin ritorna il motore con il ruleset incorporato nel binario, compilato
// una volta sola. Nessun fetch a runtime: le regole sono qui.
func Builtin() (*Motore, error) {
	builtinOnce.Do(func() {
		regole, err := CaricaRegole(rulesetJSON)
		if err != nil {
			builtinErr = fmt.Errorf("ruleset embedded: %v", err)
			return
		}
		builtin, builtinErr = Compila(regole)
	})
	return builtin, builtinErr
}

// RegoleBuiltin ritorna una copia delle regole incorporate, per combinarle con
// regole fornite a runtime (es. la config di detect) prima di compilarle.
func RegoleBuiltin() ([]Regola, error) {
	regole, err := CaricaRegole(rulesetJSON)
	if err != nil {
		return nil, fmt.Errorf("ruleset embedded: %v", err)
	}
	return regole, nil
}

// CaricaRegole interpreta un ruleset JSON (una lista di regole). Serve al
// ruleset embedded e a quelli forniti a runtime (config di detect).
func CaricaRegole(dati []byte) ([]Regola, error) {
	var regole []Regola
	if err := json.Unmarshal(dati, &regole); err != nil {
		return nil, fmt.Errorf("JSON non interpretabile: %v", err)
	}
	return regole, nil
}
