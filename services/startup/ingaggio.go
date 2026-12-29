package startup

import (
	"go-va-continous-scanner/services/agent"
	"go-va-continous-scanner/services/engagementstore"
)

// descrizioneIngaggioStore adatta lo store degli ingaggi all'interfaccia
// agent.FonteIngaggio: dà al planner il nome dell'ingaggio del run (dato non
// fidato) senza fargli toccare lo store. Non è attivo? Torna un errore che il
// planner tratta fail-open.
type descrizioneIngaggioStore struct{ s *engagementstore.Store }

func (d descrizioneIngaggioStore) DescrizioneIngaggio(id uint) (agent.DettagliIngaggio, error) {
	ig, err := d.s.Ingaggio(id)
	if err != nil {
		return agent.DettagliIngaggio{}, err
	}
	if ig == nil {
		return agent.DettagliIngaggio{}, nil
	}
	return agent.DettagliIngaggio{Nome: ig.Nome, Descrizione: ig.Descrizione}, nil
}
