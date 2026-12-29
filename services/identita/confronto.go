package identita

// Stessa dice se i e j sono la stessa persona o lo stesso token:
//
//   - due persone con lo stesso subject o la stessa email (basta uno dei
//     due);
//   - due token API con lo stesso ID; se uno dei due non ha ID (un lancio
//     salvato prima degli ID), con lo stesso nome;
//   - due token statici, sempre;
//   - nessuno e Ignoto non sono mai uguali a qualcuno.
func (i Identita) Stessa(j Identita) bool {
	if i.Tipo != j.Tipo {
		return false
	}
	switch i.Tipo {
	case Persona:
		return (i.Sub != "" && i.Sub == j.Sub) || (i.Email != "" && i.Email == j.Email)
	case APIKey:
		if i.ID != 0 && j.ID != 0 {
			return i.ID == j.ID
		}
		return i.Nome != "" && i.Nome == j.Nome
	case Token:
		return true
	}
	return false
}

// Fra dice se j è una delle identità di ids.
func Fra(ids []Identita, j Identita) bool {
	for _, i := range ids {
		if i.Stessa(j) {
			return true
		}
	}
	return false
}

func contiene(ids []Identita, j Identita) bool {
	for _, i := range ids {
		if i == j {
			return true
		}
	}
	return false
}
