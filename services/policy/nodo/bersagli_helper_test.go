package nodo

import (
	"testing"

	"go-va-continous-scanner/services/policy"
)

// I casi della review del passo 6 (ambito di prova: ok.example.com,
// *.example.com, 10.1.0.0/24, 2001:db8::/120). Prima della correzione
// ognuno passava il controllo in "applica": HostOf leggeva un host
// dell'ambito, o scartava il valore in silenzio.

// insiemeDiProva è il team "red" in applica con l'ambito di prova.
func insiemeDiProva(t *testing.T) *policy.Insieme {
	t.Helper()
	r := policy.Regola{ID: "db:1", Team: "red", Origine: policy.OrigineDB, Esito: policy.EsitoConsenti}
	for _, v := range []string{"ok.example.com", "*.example.com", "10.1.0.0/24", "2001:db8::/120"} {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			t.Fatal(err)
		}
		r.Bersagli = append(r.Bersagli, m)
	}
	return policy.Nuovo(r).ConModalita(map[string]policy.Modalita{"red": policy.ModalitaApplica})
}

// decidi fa decidere la raccolta per un nodo net:private del team red.
func decidi(t *testing.T, rc Raccolta) policy.Decisione {
	t.Helper()
	r := policy.Richiesta{WorkflowTeam: "red", Effetti: []string{"net:private"}}
	rc.Nella(&r)
	return insiemeDiProva(t).Decidi(r)
}
