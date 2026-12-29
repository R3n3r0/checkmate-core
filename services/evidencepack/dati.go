package evidencepack

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

// RigaRun riassume i run di un workflow nel periodo.
type RigaRun struct {
	WorkflowID uint
	Workflow   string
	Totali     int
	Riusciti   int
	Falliti    int
	// Ultimo è l'inizio del run più recente del periodo.
	Ultimo time.Time
}

// dati è tutto quello che entra nel pacchetto.
type dati struct {
	imp       impostazioni
	framework frameworkCatalogo
	generato  time.Time
	da, a     time.Time
	politica  findings.SLA

	aperti    []dto.FindingDTO
	risolti   []dto.FindingDTO
	accettati []dto.FindingDTO
	// totali sui finding letti, anche oltre max_findings.
	totAperti, totRisolti, totAccettati int
	perGravita                          map[string]int
	sla                                 map[string]*slaGravita
	nuoviPeriodo, risoltiPeriodo        int64
	parziale                            bool

	// compliance aperti dello storico, per controllo del framework.
	storicoCompliance map[string]*controlloIngresso
	// complianceVisti: lo storico ha finding compliance del framework
	// (aperti o risolti nel periodo), cioè compliance-map ci è passato.
	complianceVisti bool
	ingresso        *ingressoCompliance

	run        []RigaRun
	inventario []string
	visti      map[string]time.Time

	controlli []statoControllo
	avvisi    []string
}

// raccogli legge dal database i finding, i run e l'inventario.
func (e *Executor) raccogli(ctx context.Context, imp impostazioni) (*dati, error) {
	cat, err := catalogo()
	if err != nil {
		return nil, err
	}
	ora := e.now().UTC()
	d := &dati{
		imp: imp, framework: cat.Frameworks[imp.framework], generato: ora,
		da: ora.AddDate(0, 0, -imp.giorni), a: ora, politica: e.Findings.PoliticaSLA(),
		perGravita: map[string]int{}, sla: map[string]*slaGravita{},
		storicoCompliance: map[string]*controlloIngresso{}, visti: map[string]time.Time{},
	}
	for _, s := range findings.Severities {
		d.sla[string(s)] = &slaGravita{Giorni: d.politica.Giorni(string(s))}
	}
	// Una sola lettura: gli aperti più i risolti del periodo.
	dal := d.da
	// Un workflow di un team mette nel pacchetto solo i finding del team e
	// dei comuni.
	acc := findings.AccessoDelRun(ctx)
	filtro := findings.Filter{Status: model.FindingOpen, RisoltiDal: &dal, WorkflowIDs: imp.workflow, Tag: imp.tag, Accesso: acc}
	letti := 0
	err = e.Findings.Each(filtro, maxScansione, func(f dto.FindingDTO) error {
		if letti%500 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		letti++
		d.aggiungi(f)
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errLettura
	}
	if letti >= maxScansione {
		d.parziale = true
		d.avvisi = append(d.avvisi, fmt.Sprintf("oltre %d finding nel perimetro: conteggi e CSV parziali. Restringi il perimetro con workflow_ids o tag", maxScansione))
	}
	conta := findings.Filter{WorkflowIDs: imp.workflow, Tag: imp.tag, Accesso: acc}
	if d.nuoviPeriodo, err = e.Findings.ContaEventi(conta, model.FindingEventNew, d.da, d.a); err != nil {
		return nil, errLettura
	}
	if d.risoltiPeriodo, err = e.Findings.ContaEventi(conta, model.FindingEventResolved, d.da, d.a); err != nil {
		return nil, errLettura
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.run, err = e.Archivio.Run(d.da, d.a, imp.workflow, acc); err != nil {
		return nil, errLettura
	}
	if d.inventario, err = e.Archivio.Inventario(imp.tag, acc); err != nil {
		return nil, errLettura
	}
	return d, nil
}

// aggiungi conta un finding letto e, entro max_findings, lo tiene per i CSV.
func (d *dati) aggiungi(f dto.FindingDTO) {
	if f.Host != "" && !f.LastSeen.Before(d.da) {
		if f.LastSeen.After(d.visti[f.Host]) {
			d.visti[f.Host] = f.LastSeen
		}
	}
	if f.Kind == kindCompliance {
		fw, id, ok := strings.Cut(f.Key, "/")
		if ok && fw == d.imp.framework {
			d.complianceVisti = true
			if f.Status == model.FindingOpen && !f.TriageState.Suppressed() {
				d.aggiungiCompliance(id, f)
			}
		}
	}
	derivato := kindDerivato(f.Kind)
	if f.Status == model.FindingResolved {
		d.totRisolti++
		if len(d.risolti) < d.imp.maxFinding {
			d.risolti = append(d.risolti, f)
		}
		if !derivato {
			s := d.slaDi(f.Severity)
			s.Risolti++
			switch {
			case f.DueAt == nil:
				s.SenzaScadenza++
			case f.ResolvedAt != nil && !f.ResolvedAt.After(*f.DueAt):
				s.RisoltiInTempo++
			}
		}
		return
	}
	d.totAperti++
	d.perGravita[f.Severity]++
	if len(d.aperti) < d.imp.maxFinding {
		d.aperti = append(d.aperti, f)
	}
	if f.TriageState == model.TriageAcceptedRisk {
		d.totAccettati++
		if len(d.accettati) < d.imp.maxFinding {
			d.accettati = append(d.accettati, f)
		}
	}
	if !derivato {
		s := d.slaDi(f.Severity)
		s.Aperti++
		if f.Overdue {
			s.InRitardo++
		}
	}
}
