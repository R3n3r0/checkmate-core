package assetmetasync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findingevents"
	"go-va-continous-scanner/services/runctx"
)

// cambio è la modifica calcolata per un host.
type cambio struct {
	riga      int // prima riga che l'ha prodotta, da 1
	prima     *model.AssetMeta
	dopo      model.AssetMeta
	creato    bool
	invariato bool
}

// scarto è una riga che non si può applicare.
type scarto struct {
	riga   int
	host   string
	motivo string
}

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if e.Assets == nil {
		return plugincontract.Output{}, fmt.Errorf("archivio dei metadati degli host non disponibile")
	}
	runID, wfID, inRun := findingevents.IdentitaRun(ctx)
	if !imp.prova && !inRun {
		return plugincontract.Output{}, fmt.Errorf("il nodo scrive solo dentro un workflow: fuori da un run usa dry_run")
	}
	if !imp.prova && e.Audit == nil {
		return plugincontract.Output{}, fmt.Errorf("audit log non disponibile: il nodo non scrive senza lasciare traccia")
	}
	grezzo, ok := in.Data[PortRows]
	if !ok || grezzo == nil {
		return plugincontract.Output{}, fmt.Errorf("nessuna riga in ingresso: collega la porta rows")
	}
	righe, err := appiattisci(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if len(righe) > imp.maxRighe {
		return plugincontract.Output{}, fmt.Errorf("%d righe in ingresso, oltre max_rows (%d): nulla è stato scritto", len(righe), imp.maxRighe)
	}

	// Prima passata: host di ogni riga, per leggere i metadati esistenti in
	// una volta sola.
	letture, scarti, hosts, err := leggiHost(ctx, imp, righe)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Il perimetro del workflow: il suo team, o tutto per uno comune.
	run, _ := runctx.RunDi(ctx)
	perimetro, team := run.Perimetro(), run.Team
	esistenti, err := e.Assets.PerHost(hosts)
	if err != nil {
		// Il messaggio del database resta nel log dell'host.
		return plugincontract.Output{}, fmt.Errorf("lettura dei metadati degli host fallita")
	}

	// Seconda passata: il nuovo stato di ogni host. Un host ripetuto si
	// applica una volta sola, con la prima riga: due righe in disaccordo
	// sullo stesso host sono un problema della sorgente, non da risolvere a
	// caso.
	cambi := []*cambio{}
	perHost := map[string]*cambio{}
	for i, l := range letture {
		if l.host == "" {
			continue
		}
		if c, dup := perHost[l.host]; dup {
			scarti = append(scarti, scarto{riga: i + 1, host: l.host, motivo: fmt.Sprintf("host già nella riga %d", c.riga)})
			continue
		}
		var prima *model.AssetMeta
		if m, ok := esistenti[l.host]; ok {
			prima = &m
		}
		// Un workflow di un team scrive solo gli asset del suo team: quelli
		// comuni e degli altri team non li tocca (né dice di chi sono).
		if prima != nil && !perimetro.Gestisce(prima.Team) {
			scarti = append(scarti, scarto{riga: i + 1, host: l.host, motivo: "host fuori dal team del workflow"})
			continue
		}
		// Un host scoperto da un run non è ancora nell'inventario: per
		// create_missing conta come uno senza metadati.
		if (prima == nil || prima.Status == model.AssetDiscovered) && !imp.crea && !imp.conferma {
			scarti = append(scarti, scarto{riga: i + 1, host: l.host, motivo: "host senza metadati e create_missing è false"})
			continue
		}
		dopo, motivo := applica(imp, l.host, prima, l.riga)
		if motivo != "" {
			scarti = append(scarti, scarto{riga: i + 1, host: l.host, motivo: motivo})
			continue
		}
		if prima == nil {
			dopo.Team = team
		}
		c := &cambio{riga: i + 1, prima: prima, dopo: dopo, creato: prima == nil}
		c.invariato = prima != nil && uguali(*prima, dopo)
		if prima == nil && dopo.Owner == "" && dopo.Tags == "" && dopo.Criticality == "" {
			// Niente da scrivere per un host nuovo: non si crea una riga vuota.
			c.invariato = true
		}
		perHost[l.host] = c
		cambi = append(cambi, c)
	}

	var daScrivere []model.AssetMeta
	creati, aggiornati, invariati := 0, 0, 0
	for _, c := range cambi {
		switch {
		case c.invariato:
			invariati++
		case c.creato:
			creati++
			daScrivere = append(daScrivere, c.dopo)
		default:
			aggiornati++
			daScrivere = append(daScrivere, c.dopo)
		}
	}
	sommario := map[string]any{
		"rows": len(righe), "hosts": len(cambi), "created": creati, "updated": aggiornati,
		"unchanged": invariati, "rejected": len(scarti), "dry_run": imp.prova,
		"confirm": imp.conferma,
		"fields":  campiOrdinati(imp.campi), "max_changes": imp.maxCambi,
	}
	if len(daScrivere) > imp.maxCambi {
		if !imp.prova {
			return plugincontract.Output{}, fmt.Errorf("%d host da modificare, oltre max_changes (%d): nulla è stato scritto. Controlla la sorgente o alza max_changes", len(daScrivere), imp.maxCambi)
		}
		sommario["warning"] = fmt.Sprintf("%d modifiche, oltre max_changes (%d): senza dry_run il nodo fallirebbe senza scrivere", len(daScrivere), imp.maxCambi)
	}
	if !imp.prova && len(daScrivere) > 0 {
		if err := ctx.Err(); err != nil {
			return plugincontract.Output{}, err
		}
		actor := fmt.Sprintf("workflow %d (%s, run %d)", wfID, Nome, runID)
		if err := e.Assets.Applica(daScrivere, actor, imp.conferma); err != nil {
			if errors.Is(err, assets.ErrDuplicate) || errors.Is(err, assets.ErrNotFound) {
				// Una modifica dalla console fra la lettura e la scrittura.
				return plugincontract.Output{}, fmt.Errorf("i metadati degli host sono cambiati durante la sincronizzazione: nulla è stato scritto, riprova")
			}
			return plugincontract.Output{}, fmt.Errorf("salvataggio dei metadati degli host fallito: nulla è stato scritto")
		}
		e.registraAudit(cambi, wfID, runID)
	}

	voci, tabella := descrivi(imp, cambi, scarti)
	render, _ := json.Marshal(map[string]any{"rows": tabella})
	return plugincontract.Output{
		Data:   map[string]any{PortResult: sommario, PortChanges: voci},
		Render: render,
	}, nil
}
