package assetmetasync

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findings"
)

// applica calcola i metadati dell'host dopo la riga, con la stessa
// validazione della console. motivo non vuoto = riga scartata.
func applica(imp impostazioni, host string, prima *model.AssetMeta, riga map[string]any) (model.AssetMeta, string) {
	req := dto.AssetRequest{Host: host}
	var base model.AssetMeta
	if prima != nil {
		base = *prima
	}
	req.Owner, req.Tags, req.Criticality, req.Notes = base.Owner, findings.SplitTags(base.Tags), base.Criticality, base.Notes

	if imp.campi[CampoOwner] {
		v, presente := valoreTesto(riga, imp.owner)
		if v == "" && presente == errTipo {
			return model.AssetMeta{}, imp.owner + ": deve essere un testo"
		}
		if v != "" || (imp.cancella && presente == nil) {
			req.Owner = v
		}
	}
	if imp.campi[CampoTags] {
		tags, ok := tagDi(valore(riga, imp.tags))
		if !ok {
			return model.AssetMeta{}, imp.tags + ": deve essere una lista o un testo separato da virgole"
		}
		switch {
		case len(tags) > 0 && imp.sostituisci:
			req.Tags = tags
		case len(tags) > 0:
			req.Tags = append(append([]string{}, req.Tags...), tags...)
		case imp.cancella && presenteIn(riga, imp.tags):
			req.Tags = nil
		}
		req.Tags = senzaDoppioni(req.Tags)
	}
	if imp.campi[CampoCriticality] {
		v, presente := valoreTesto(riga, imp.crit)
		if v == "" && presente == errTipo {
			return model.AssetMeta{}, imp.crit + ": deve essere un testo o un numero"
		}
		if t, ok := imp.mappa[strings.ToLower(v)]; ok {
			v = t
		}
		if v != "" || (imp.cancella && presente == nil) {
			req.Criticality = v
		}
	}
	m, err := assets.Validate(req)
	if err != nil {
		return model.AssetMeta{}, strings.TrimPrefix(err.Error(), assets.ErrInvalid.Error()+": ")
	}
	m.ID, m.UpdatedBy, m.CreatedAt = base.ID, base.UpdatedBy, base.CreatedAt
	return m, ""
}

// uguali dice se la riga non cambia nulla di ciò che il nodo scrive.
func uguali(a, b model.AssetMeta) bool {
	return a.Owner == b.Owner && a.Tags == b.Tags && a.Criticality == b.Criticality
}

// registraAudit scrive un evento per host modificato.
func (e *Executor) registraAudit(cambi []*cambio, wfID, runID uint) {
	ora := e.now()
	for _, c := range cambi {
		if c.invariato {
			continue
		}
		stato := 200
		if c.creato {
			stato = 201
		}
		e.Audit(model.AuditEvent{
			At: ora, Method: "SYNC", Path: fmt.Sprintf("/api/workflows/%d (%s)", wfID, ID), Status: stato,
			Role: "workflow", Actor: fmt.Sprintf("workflow %d, run %d", wfID, runID), TargetID: troncato(c.dopo.Host, 190),
		})
	}
}
