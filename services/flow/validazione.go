package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// validateGraph verifica che ogni nodo referenzi un plugin caricato e che ogni
// edge colleghi porte esistenti e dello stesso tipo. È la garanzia che un flow
// non possa mettere in cascata plugin con input/output incompatibili.
func (s *Service) validateGraph(req *dto.WorkflowCreateRequest) error {
	if err := ValidaParametri(req.Params); err != nil {
		return err
	}
	if err := controllaRiferimenti(req.Params, req.Nodes); err != nil {
		return err
	}
	manByKey := map[string]plugincontract.Manifest{}
	pluginDi := map[string]string{}
	for _, n := range req.Nodes {
		pluginDi[n.Key] = n.PluginID
		e, ok := s.registry.Get(n.PluginID)
		if !ok {
			return fmt.Errorf("nodo %q: plugin %q non caricato nel registry", n.Key, n.PluginID)
		}
		manByKey[n.Key] = e.Manifest
		if v, ok := s.registry.(ValidatoreConfig); ok {
			if err := v.ValidaConfig(n.PluginID, n.Config); err != nil {
				return fmt.Errorf("nodo %q: %w", nomeNodo(n), err)
			}
		}
	}
	// Porte di ingresso collegate, per nodo: servono a verificare che nessun
	// input obbligatorio resti scoperto.
	collegate := map[string]map[string]bool{}
	for _, ed := range req.Edges {
		if collegate[ed.ToKey] == nil {
			collegate[ed.ToKey] = map[string]bool{}
		}
		collegate[ed.ToKey][ed.ToPort] = true
	}

	for _, n := range req.Nodes {
		for _, p := range manByKey[n.Key].Inputs {
			if p.Required && !collegate[n.Key][p.Name] {
				return fmt.Errorf("il nodo %q richiede l'ingresso %q (%s), che non è collegato a nessun nodo a monte",
					nomeNodo(n), p.Name, p.Type)
			}
		}
	}

	for _, ed := range req.Edges {
		src, ok := manByKey[ed.FromKey]
		if !ok {
			return fmt.Errorf("edge: from_key %q non corrisponde ad alcun nodo", ed.FromKey)
		}
		dst, ok := manByKey[ed.ToKey]
		if !ok {
			return fmt.Errorf("edge: to_key %q non corrisponde ad alcun nodo", ed.ToKey)
		}
		outType, ok := portType(src.Outputs, ed.FromPort)
		if !ok {
			return fmt.Errorf("edge: il plugin del nodo %q non espone la porta di uscita %q", ed.FromKey, ed.FromPort)
		}
		inType, ok := portType(dst.Inputs, ed.ToPort)
		if !ok {
			return fmt.Errorf("edge: il plugin del nodo %q non espone la porta di ingresso %q", ed.ToKey, ed.ToPort)
		}
		// Il tipo jolly "any" è compatibile con qualunque tipo (nodi generici,
		// es. LLM), tranne "unscoped": bersagli non filtrati dallo scope vanno
		// solo a un ingresso "unscoped" (surface-scope).
		if (outType == plugincontract.TypeUnscoped || inType == plugincontract.TypeUnscoped) && outType != inType {
			return fmt.Errorf("edge %s.%s (%s) → %s.%s (%s): una porta %q porta bersagli fuori dallo scope e si collega solo a un ingresso %q, come search di surface-scope",
				ed.FromKey, ed.FromPort, outType, ed.ToKey, ed.ToPort, inType, plugincontract.TypeUnscoped, plugincontract.TypeUnscoped)
		}
		if !plugincontract.PortTypesCompatible(outType, inType) {
			return fmt.Errorf("edge %s.%s (%s) → %s.%s (%s): tipi di porta incompatibili",
				ed.FromKey, ed.FromPort, outType, ed.ToKey, ed.ToPort, inType)
		}
		// Una porta che richiede un'approvazione si collega solo all'uscita
		// approved di approval-gate: l'azione parte dopo la decisione di una
		// persona, e l'engine lo verifica di nuovo a ogni esecuzione.
		if richiedeApprovazione(dst.Inputs, ed.ToPort) &&
			(pluginDi[ed.FromKey] != pluginhost.NodoApprovazione || ed.FromPort != pluginhost.PortaApprovato) {
			return fmt.Errorf("edge %s.%s → %s.%s: l'ingresso %q accetta solo l'uscita %q di approval-gate, per far partire l'azione dopo un'approvazione",
				ed.FromKey, ed.FromPort, ed.ToKey, ed.ToPort, ed.ToPort, pluginhost.PortaApprovato)
		}
	}
	return nil
}

// nomeNodo preferisce il nome dato dall'utente alla chiave tecnica: è quello
// che vede sul canvas.
func nomeNodo(n dto.NodeCreateDTO) string {
	if n.Name != "" {
		return n.Name
	}
	return n.Key
}

// richiedeApprovazione dice se la porta name ha RequiresApproval.
func richiedeApprovazione(ports []plugincontract.Port, name string) bool {
	for _, p := range ports {
		if p.Name == name {
			return p.RequiresApproval
		}
	}
	return false
}

func portType(ports []plugincontract.Port, name string) (string, bool) {
	for _, p := range ports {
		if p.Name == name {
			return p.Type, true
		}
	}
	return "", false
}
