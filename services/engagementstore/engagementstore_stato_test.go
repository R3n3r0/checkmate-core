package engagementstore

import (
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
)

// TestNoAutoApprovazione: chi crea l'ingaggio non può approvarlo.
func TestNoAutoApprovazione(t *testing.T) {
	s := NewStore(nuovoDB(t))
	v, err := s.Crea(reqValida(), "mario")
	require.NoError(t, err)
	_, _, err = s.Approva(v.ID, "mario")
	require.ErrorIs(t, err, ErrAutoApprovazione)
	// Resta in bozza.
	_, err = s.Ingaggio(v.ID)
	require.Error(t, err)
}

// TestCacheVersione: un secondo store vede le modifiche del primo quando la
// versione cambia (Controlla ricarica), e una modifica incrementa la versione
// dell'ingaggio.
func TestCacheVersione(t *testing.T) {
	db := nuovoDB(t)
	s1 := NewStore(db)
	s2 := NewStore(db)

	v, err := s1.Crea(reqValida(), "mario")
	require.NoError(t, err)
	_, ok, err := s1.Approva(v.ID, "lucia")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, uint(1), v.Versione)

	// s2 non ha ancora caricato: carica e vede l'ingaggio attivo.
	require.NoError(t, s2.Carica())
	ig, err := s2.Ingaggio(v.ID)
	require.NoError(t, err)
	require.Equal(t, uint(1), ig.Versione)

	// s1 modifica l'ingaggio: la versione sale.
	r := reqValida()
	r.Nome = "Nome cambiato"
	agg, ok, err := s1.Aggiorna(v.ID, r, "mario")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, uint(2), agg.Versione)

	// s2 non ha ancora ricaricato: vede la vecchia versione finché non controlla.
	ig, err = s2.Ingaggio(v.ID)
	require.NoError(t, err)
	require.Equal(t, uint(1), ig.Versione)

	// Al controllo periodico la versione di settings è cambiata: s2 ricarica.
	s2.Controlla()
	ig, err = s2.Ingaggio(v.ID)
	require.NoError(t, err)
	require.Equal(t, uint(2), ig.Versione, "s2 deve ricaricare dopo il cambio di versione")
}

// TestSospeso: un ingaggio sospeso non decide più (fail-closed), riattivato sì.
func TestSospeso(t *testing.T) {
	s := NewStore(nuovoDB(t))
	v, err := s.Crea(reqValida(), "mario")
	require.NoError(t, err)
	_, _, err = s.Approva(v.ID, "lucia")
	require.NoError(t, err)

	_, ok, err := s.CambiaStato(v.ID, model.EngagementSospeso, "mario")
	require.NoError(t, err)
	require.True(t, ok)
	_, err = s.Ingaggio(v.ID)
	require.Error(t, err, "un ingaggio sospeso non decide più")

	_, _, err = s.CambiaStato(v.ID, model.EngagementAttivo, "mario")
	require.NoError(t, err)
	_, err = s.Ingaggio(v.ID)
	require.NoError(t, err)

	// Chiuso: non si riattiva.
	_, _, err = s.CambiaStato(v.ID, model.EngagementChiuso, "mario")
	require.NoError(t, err)
	_, _, err = s.CambiaStato(v.ID, model.EngagementAttivo, "mario")
	require.ErrorIs(t, err, ErrTransizione)
}
