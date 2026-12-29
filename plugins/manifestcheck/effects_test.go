package manifestcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// costantiEffetto sono le costanti di plugincontract che un manifest può
// usare in Effects, per nome. TestEffettiDeiPluginInclusi controlla che
// coincidano con plugincontract.EffettiNoti.
var costantiEffetto = map[string]plugincontract.Effect{
	"EffectNetPublic":      plugincontract.EffectNetPublic,
	"EffectNetPrivate":     plugincontract.EffectNetPrivate,
	"EffectIntrusive":      plugincontract.EffectIntrusive,
	"EffectReadsAllData":   plugincontract.EffectReadsAllData,
	"EffectWritesExternal": plugincontract.EffectWritesExternal,
	"EffectSecrets":        plugincontract.EffectSecrets,
	"EffectNone":           plugincontract.EffectNone,
}

// TestEffettiDeiPluginInclusi verifica che ogni plugin incluso (una cartella
// plugins/<nome> con un letterale plugincontract.Manifest{...} non vuoto in
// un file che non è _test.go) dichiari Effects nel letterale: almeno un
// elemento, solo costanti plugincontract.Effect* note, niente doppioni e
// EffectNone da solo. Legge i sorgenti con go/parser, senza compilare i
// plugin. Il messaggio elenca i plugin da sistemare.
func TestEffettiDeiPluginInclusi(t *testing.T) {
	if len(costantiEffetto) != len(plugincontract.EffettiNoti) {
		t.Fatalf("costantiEffetto ha %d effetti, plugincontract.EffettiNoti %d: aggiornare il test", len(costantiEffetto), len(plugincontract.EffettiNoti))
	}
	for _, e := range plugincontract.EffettiNoti {
		trovato := false
		for _, v := range costantiEffetto {
			trovato = trovato || v == e
		}
		if !trovato {
			t.Fatalf("effetto %q senza costante in costantiEffetto", e)
		}
	}

	radice, err := radiceRepo()
	if err != nil {
		t.Fatal(err)
	}
	cartelle, err := os.ReadDir(filepath.Join(radice, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	var mancanti, errati []string
	plugin := 0
	for _, c := range cartelle {
		if !c.IsDir() {
			continue
		}
		problemi, trovati, err := effettiCartella(filepath.Join(radice, "plugins", c.Name()))
		if err != nil {
			t.Fatalf("plugins/%s: %v", c.Name(), err)
		}
		if trovati == 0 {
			continue
		}
		plugin++
		for _, p := range problemi {
			if p == senzaEffetti {
				mancanti = append(mancanti, c.Name())
			} else {
				errati = append(errati, c.Name()+": "+p)
			}
		}
	}
	if plugin < minPlugin {
		t.Fatalf("trovati solo %d plugin con un manifest: la scansione dei sorgenti si è rotta", plugin)
	}
	sort.Strings(mancanti)
	if len(mancanti) > 0 {
		t.Errorf("%d plugin su %d senza Effects nel manifest (docs/plugin-dev/02-contract.md, Effetti):\n  %s",
			len(mancanti), plugin, strings.Join(mancanti, "\n  "))
	}
	if len(errati) > 0 {
		t.Errorf("Effects non validi:\n  %s", strings.Join(errati, "\n  "))
	}
}

// senzaEffetti è il problema di un manifest che non ha il campo Effects, o
// lo ha vuoto.
const senzaEffetti = "senza Effects"

// effettiCartella controlla i letterali plugincontract.Manifest{...} non
// vuoti dei file non _test.go della cartella dir. Ritorna i problemi
// trovati e quanti letterali ha visto.
func effettiCartella(dir string) ([]string, int, error) {
	fset := token.NewFileSet()
	file, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, 0, err
	}
	var problemi []string
	trovati := 0
	for _, f := range file {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, 0, err
		}
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || !eSelettore(lit.Type, "Manifest") || len(lit.Elts) == 0 {
				return true
			}
			trovati++
			problemi = append(problemi, effettiLetterale(lit)...)
			return true
		})
	}
	return problemi, trovati, nil
}

// effettiLetterale controlla il campo Effects di un letterale del manifest.
func effettiLetterale(lit *ast.CompositeLit) []string {
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Effects" {
			continue
		}
		val, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			return []string{"Effects non è un letterale []plugincontract.Effect{...}"}
		}
		if len(val.Elts) == 0 {
			return []string{senzaEffetti}
		}
		var problemi []string
		visti := map[string]bool{}
		for _, e := range val.Elts {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok || !eSelettore(sel, sel.Sel.Name) {
				problemi = append(problemi, "Effects deve usare le costanti plugincontract.Effect*, non valori scritti a mano")
				continue
			}
			if _, noto := costantiEffetto[sel.Sel.Name]; !noto {
				problemi = append(problemi, "effetto sconosciuto plugincontract."+sel.Sel.Name)
				continue
			}
			if visti[sel.Sel.Name] {
				problemi = append(problemi, "effetto ripetuto plugincontract."+sel.Sel.Name)
			}
			visti[sel.Sel.Name] = true
		}
		if visti["EffectNone"] && len(visti) > 1 {
			problemi = append(problemi, "EffectNone insieme ad altri effetti")
		}
		return problemi
	}
	return []string{senzaEffetti}
}

// eSelettore dice se x è plugincontract.<nome>.
func eSelettore(x ast.Expr, nome string) bool {
	sel, ok := x.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != nome {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "plugincontract"
}
