package exposuregraph

import (
	"context"

	"go-va-continous-scanner/plugins/findingkit"
)

// costruisci compone il grafo dagli ingressi raccolti.
func costruisci(ctx context.Context, imp impostazioni, d *dati, src Sorgente) (*grafo, error) {
	g := &grafo{nodi: map[string]*nodo{}, uscenti: map[string][]arco{}, radice: findingkit.ImprontaInternet()}
	g.nodo(g.radice, "internet", findingkit.TipoInternet)

	// Gli host e i servizi dei finding.
	aggiungiFindingDiHost(g, imp, d)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Le relazioni tra le entità.
	aggiungiRelazioni(g, imp, d)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Zone, metadati degli host, entry point e bersagli.
	if err := decoraNodi(ctx, g, imp, src); err != nil {
		return nil, err
	}

	ordinaGrafo(g)
	return g, nil
}
