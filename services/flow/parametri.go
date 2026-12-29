package flow

// Parametri dei workflow.
//
// Un workflow dichiara i parametri che chiede a ogni esecuzione
// (dto.WorkflowParam) e i nodi li usano nella config come
// "{{params.<nome>}}". I valori arrivano dal run (POST /run {"params": …})
// o dal trigger, e il run li salva: così lo stesso workflow serve per
// bersagli diversi, e si sa sempre su cosa è girato un run.
//
// La sostituzione lavora sul JSON già letto, mai sul testo: un valore non
// può aggiungere chiavi o chiudere stringhe nella config. Un campo che è
// solo il segnaposto prende il valore così com'è (una lista resta una
// lista); un segnaposto dentro un testo più lungo si sostituisce col testo
// del valore, e lì una lista non è ammessa. Un parametro facoltativo senza
// valore toglie il campo che è solo il suo segnaposto, così il plugin usa il
// suo default.
//
// Ambito: i valori del run ne danno l'impronta (Ambito, in ambiti.go).
// Finding, stato dei nodi e relazioni sono separati per ambito: un run su un
// altro dominio non risolve i finding del primo, né gli passa lo stato dei
// suoi nodi.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
)

// Tipi di parametro.
const (
	ParamString = "string"
	ParamList   = "list"
)

// Limiti dei parametri e dei loro valori.
const (
	MaxParams         = 20
	MaxParamTitle     = 100
	MaxParamDesc      = 500
	MaxValoreBytes    = 2048
	MaxElementiLista  = 1000
	MaxParametriBytes = 256 << 10
)

var (
	nomeParam = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	// segnaposto trova "{{params.nome}}", con spazi facoltativi dentro le
	// graffe. Il nome si verifica dopo, per dire quale non è dichiarato.
	segnaposto = regexp.MustCompile(`\{\{\s*params\.([A-Za-z0-9_]+)\s*\}\}`)
)

// ParametriError è un errore nei parametri o nei loro valori: il messaggio
// va al client (400).
type ParametriError struct{ Motivo string }

func (e *ParametriError) Error() string { return e.Motivo }

func errParam(format string, a ...any) error {
	return &ParametriError{fmt.Sprintf(format, a...)}
}

// ValidaParametri controlla le definizioni dei parametri di un workflow.
func ValidaParametri(defs []dto.WorkflowParam) error {
	if len(defs) > MaxParams {
		return errParam("al massimo %d parametri", MaxParams)
	}
	visti := map[string]bool{}
	for i, d := range defs {
		if !nomeParam.MatchString(d.Name) {
			return errParam("parametro %d: il nome deve avere minuscole, cifre e _, partire da una lettera ed essere lungo al massimo 40", i+1)
		}
		if visti[d.Name] {
			return errParam("parametro %q ripetuto", d.Name)
		}
		visti[d.Name] = true
		if d.Type != ParamString && d.Type != ParamList {
			return errParam("parametro %q: il tipo deve essere %q o %q", d.Name, ParamString, ParamList)
		}
		if utf8.RuneCountInString(d.Title) > MaxParamTitle || utf8.RuneCountInString(d.Description) > MaxParamDesc ||
			haControllo(d.Title) || haControllo(d.Description) {
			return errParam("parametro %q: titolo o descrizione troppo lunghi o con caratteri di controllo", d.Name)
		}
		if d.Default != nil {
			if _, err := valoreDi(d, d.Default); err != nil {
				return errParam("parametro %q: default non valido: %s", d.Name, err.Error())
			}
		}
	}
	return nil
}

// RiferimentiConfig ritorna i nomi dei parametri usati nella config di un
// nodo, in ordine e senza doppioni.
func RiferimentiConfig(config string) []string {
	visti := map[string]bool{}
	var out []string
	for _, m := range segnaposto.FindAllStringSubmatch(config, -1) {
		if !visti[m[1]] {
			visti[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// controllaRiferimenti verifica che i nodi usino solo parametri dichiarati.
func controllaRiferimenti(defs []dto.WorkflowParam, nodes []dto.NodeCreateDTO) error {
	dichiarati := map[string]bool{}
	for _, d := range defs {
		dichiarati[d.Name] = true
	}
	for _, n := range nodes {
		for _, nome := range RiferimentiConfig(string(n.Config)) {
			if !dichiarati[nome] {
				return errParam("nodo %q: la config usa {{params.%s}}, che il workflow non dichiara", nomeNodo(n), nome)
			}
		}
	}
	return nil
}

// RisolviParametri controlla i valori dati per un run e li completa con i
// default. Un nome che il workflow non dichiara è un errore: un refuso non
// deve far girare il workflow col default senza dirlo. Ritorna nil per un
// workflow senza parametri.
func RisolviParametri(defs []dto.WorkflowParam, dati map[string]any) (map[string]any, error) {
	perNome := make(map[string]dto.WorkflowParam, len(defs))
	for _, d := range defs {
		perNome[d.Name] = d
	}
	nomi := make([]string, 0, len(dati))
	for k := range dati {
		nomi = append(nomi, k)
	}
	sort.Strings(nomi)
	for _, k := range nomi {
		if _, ok := perNome[k]; !ok {
			return nil, errParam("il workflow non ha il parametro %q", clipParam(k))
		}
	}
	if len(defs) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(defs))
	for _, d := range defs {
		v, dato := dati[d.Name]
		if !dato || v == nil {
			v = d.Default
		}
		if v == nil {
			if d.Required {
				return nil, errParam("manca il parametro obbligatorio %q", d.Name)
			}
			continue
		}
		val, err := valoreDi(d, v)
		if err != nil {
			return nil, errParam("parametro %q: %s", d.Name, err.Error())
		}
		if vuoto(val) {
			if d.Required {
				return nil, errParam("il parametro obbligatorio %q è vuoto", d.Name)
			}
			continue
		}
		out[d.Name] = val
	}
	// Il tetto vale per i valori del run come per quelli di un trigger:
	// finiscono nel run, nello storico e in ogni config che li usa.
	if b, err := json.Marshal(out); err != nil || len(b) > MaxParametriBytes {
		return nil, errParam("i valori dei parametri superano %d byte", MaxParametriBytes)
	}
	return out, nil
}
