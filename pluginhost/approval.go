package pluginhost

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Le porte con RequiresApproval (plugincontract.Port) accettano solo ciò
// che esce dall'uscita "approved" del nodo di approvazione. Il nodo vive in
// services/approvals, che importa questo package: l'ID è ripetuto qui, e un
// test di services/approvals verifica che i due restino uguali.
const (
	// NodoApprovazione è l'ID nel registry di approval-gate@builtin.
	NodoApprovazione = "approval-gate@builtin"
	// PortaApprovato è l'uscita del gate da cui passa ciò che è stato
	// approvato.
	PortaApprovato = "approved"
)

type chiaveApprovati struct{}

// ConIngressiApprovati mette nel contesto le porte di ingresso del nodo il
// cui valore è arrivato dall'uscita approved di approval-gate. Lo fa solo
// l'engine dei workflow (services/flow), che conosce gli edge: chi esegue un
// plugin fuori da un run non ha modo di dichiarare un valore approvato.
func ConIngressiApprovati(ctx context.Context, porte map[string]bool) context.Context {
	if len(porte) == 0 {
		return ctx
	}
	copia := make(map[string]bool, len(porte))
	for k, v := range porte {
		if v {
			copia[k] = true
		}
	}
	return context.WithValue(ctx, chiaveApprovati{}, copia)
}

func ingressiApprovati(ctx context.Context) map[string]bool {
	m, _ := ctx.Value(chiaveApprovati{}).(map[string]bool)
	return m
}

// VerificaApprovazione controlla che ogni porta con RequiresApproval che
// porta un valore sia fra quelle approvate del contesto. Il messaggio non
// cita il valore, che è il dato da approvare.
func VerificaApprovazione(ctx context.Context, m plugincontract.Manifest, dati map[string]any) error {
	approvati := ingressiApprovati(ctx)
	var mancanti []string
	for _, p := range m.Inputs {
		if !p.RequiresApproval {
			continue
		}
		if v, ok := dati[p.Name]; ok && v != nil && !approvati[p.Name] {
			mancanti = append(mancanti, p.Name)
		}
	}
	if len(mancanti) == 0 {
		return nil
	}
	sort.Strings(mancanti)
	return fmt.Errorf("l'ingresso %s di %s accetta solo ciò che esce da %s.%s: collega il nodo dopo un'approvazione",
		strings.Join(mancanti, ", "), m.Name, NodoApprovazione, PortaApprovato)
}
