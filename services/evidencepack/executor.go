// Package evidencepack implementa il nodo evidence-pack@builtin: compone il
// pacchetto di evidenze per un audit (ISO/IEC 27001, NIS2, DORA, PCI DSS)
// come archivio ZIP con un PDF di sintesi, i CSV dei controlli, dello
// storico dei finding, dei rischi accettati, dell'aderenza SLA, dei run e
// della copertura dell'inventario, e un manifest con lo SHA-256 di ogni file
// firmato ed25519.
//
// La chiave di firma è dedicata: deriva dalla chiave dei segreti con uno
// scopo suo (ScopoChiave), separata da quella dei link di approvazione e
// dalle chiavi che firmano i plugin. La chiave pubblica si legge da
// GET /api/evidence-pack/public-key.
//
// È un decoratore del registry come findings-report: gestisce da sé il suo
// ID e passa tutto il resto al registry. Come findings-report è una vista
// pura (docs/plugin-dev/03-findings.md): non emette l'uscita findings.
//
// Il pacchetto è un supporto all'audit, non una certificazione: lo stato
// dei controlli viene dalla mappatura indicativa di compliance-map e dai
// dati dello scanner, e lo dice in ogni file.
package evidencepack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di findingsreport.Registro.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Sorgente sono i finding del pacchetto; findings.Store la soddisfa.
type Sorgente interface {
	Each(f findings.Filter, limit int, fn func(dto.FindingDTO) error) error
	ContaEventi(f findings.Filter, tipo model.FindingEventType, da, a time.Time) (int64, error)
	PoliticaSLA() findings.SLA
}

// Archivio sono i run del periodo e l'inventario degli host; ArchivioDB lo
// soddisfa.
type Archivio interface {
	// acc, se non nil, tiene i soli run dei workflow e gli asset che vede.
	Run(da, a time.Time, workflowIDs []uint, acc *accesso.Accesso) ([]RigaRun, error)
	Inventario(tag string, acc *accesso.Accesso) ([]string, error)
}

// Executor decora il registry con il nodo evidence-pack.
type Executor struct {
	inner Registro
	// Findings, Archivio e Firma vanno impostati dopo la creazione del
	// servizio dei workflow e del cifratore. nil = il nodo fallisce.
	Findings Sorgente
	Archivio Archivio
	Firma    *Firmatario
	// now è l'orologio del periodo; i test lo sostituiscono.
	now func() time.Time
}

// New decora il registry.
func New(inner Registro) *Executor {
	return &Executor{inner: inner, now: func() time.Time { return time.Now().UTC() }}
}

// Execute esegue il nodo o, per ogni altro ID, delega al registry.
func (e *Executor) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if id != ID {
		return e.inner.Execute(ctx, id, in)
	}
	return e.esegui(ctx, in)
}

// errLettura è l'errore che arriva al run quando il database non risponde:
// il messaggio del database resta nel log dell'host.
var errLettura = errors.New("lettura dello storico per il pacchetto di evidenze fallita")

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	switch {
	case e.Findings == nil || e.Archivio == nil:
		return plugincontract.Output{}, fmt.Errorf("storico dei finding non disponibile")
	case e.Firma == nil:
		return plugincontract.Output{}, fmt.Errorf("chiave di firma del pacchetto non disponibile")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	ingresso, avvisoIngresso := leggiCompliance(in.Data[PortCompliance], imp.framework)

	d, err := e.raccogli(ctx, imp)
	if err != nil {
		return plugincontract.Output{}, err
	}
	d.ingresso = ingresso
	if avvisoIngresso != "" {
		d.avvisi = append(d.avvisi, avvisoIngresso)
	}
	d.controlli = statoControlli(d)
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}

	pk, err := e.componi(d)
	if err != nil {
		return plugincontract.Output{}, err
	}
	dati := map[string]any{}
	if len(pk.zip) > imp.maxByte {
		d.avvisi = append(d.avvisi, fmt.Sprintf("pacchetto di %d byte oltre max_attachment_bytes (%d): attachment non emessa. Restringi il perimetro o abbassa max_findings", len(pk.zip), imp.maxByte))
	} else {
		dati[PortAttachment] = pk.allegato()
	}
	md := markdown(d, pk)
	dati[PortReport] = md
	dati[PortResult] = sommario(d, pk, dati[PortAttachment] != nil)
	render, _ := json.Marshal(map[string]any{"text": md})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// pulisciRiga riduce un testo a una riga senza caratteri di controllo.
func pulisciRiga(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
