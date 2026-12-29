package main

import (
	"context"
	"fmt"
	"net/netip"

	"go-va-continous-scanner/plugincontract"
)

func (tlsdeep) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := valida(cfg, true)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	host, portaURL, err := Bersaglio(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if len(o.Porte) == 0 {
		o.Porte = []int{portaDefault}
		if portaURL > 0 {
			o.Porte = []int{portaURL}
		}
	}
	if o.SNI == "" {
		if _, err := netip.ParseAddr(host); err != nil {
			o.SNI = host
		}
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	e := &esame{o: o, host: host, crl: nuovaCacheCRL()}
	e.esegui(cctx)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	if cctx.Err() != nil {
		e.incompleta("tempo esaurito prima di finire gli esami")
	}
	return e.output(), nil
}
