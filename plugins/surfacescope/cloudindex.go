package main

import (
	"context"
	"net/netip"

	"go-va-continous-scanner/plugins/cloudranges"
)

// etichettatore da' le etichette cloud di un IP. In produzione e' un
// *cloudranges.Indice; i test lo sostituiscono.
type etichettatore interface {
	Cerca(ip netip.Addr) []cloudranges.Etichetta
}

// caricaIndice carica le etichette cloud dal solo snapshot: il plugin non
// esce in rete.
var caricaIndice = func(ctx context.Context) (etichettatore, []cloudranges.Fonte, error) {
	idx, err := cloudranges.Carica(ctx, cloudranges.Opzioni{SoloSnapshot: true})
	if err != nil {
		return nil, nil, err
	}
	return idx, idx.Fonti(), nil
}
