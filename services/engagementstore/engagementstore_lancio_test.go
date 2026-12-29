package engagementstore

import (
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"github.com/stretchr/testify/require"
)

// TestFailClosed: senza cache caricata (DB chiuso) o con un ingaggio non
// attivo, Ingaggio ritorna un errore (l'offensivo non parte). id 0 è nil, nil.
func TestFailClosed(t *testing.T) {
	// id 0 non è un ingaggio: nessun errore.
	s := NewStore(nuovoDB(t))
	ig, err := s.Ingaggio(0)
	require.NoError(t, err)
	require.Nil(t, ig)

	// DB chiuso: la cache non si carica, Ingaggio è fail-closed.
	dbRotto := nuovoDB(t)
	sql, err := dbRotto.DB()
	require.NoError(t, err)
	require.NoError(t, sql.Close())
	sr := NewStore(dbRotto)
	require.Error(t, sr.Carica())
	_, err = sr.Ingaggio(7)
	require.Error(t, err, "senza cache caricata l'ingaggio è fail-closed")

	// Un ingaggio in bozza non è attivo: fail-closed finché non è approvato.
	s2 := NewStore(nuovoDB(t))
	v, err := s2.Crea(reqValida(), "mario")
	require.NoError(t, err)
	require.Equal(t, model.EngagementDraft, v.Stato)
	_, err = s2.Ingaggio(v.ID)
	require.Error(t, err, "un draft non è attivo: fail-closed")

	// Approvato da un'altra persona, diventa leggibile.
	_, ok, err := s2.Approva(v.ID, "lucia")
	require.NoError(t, err)
	require.True(t, ok)
	got, err := s2.Ingaggio(v.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, v.ID, got.ID)
	require.Len(t, got.Modelli, 2)
}

// TestPerLancio: l'aggancio di un run a un ingaggio al lancio
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.6). Lega SOLO a un ingaggio attivo (come
// la policy, fail-closed) e visibile a chi lancia; id 0 è "nessun ingaggio".
func TestPerLancio(t *testing.T) {
	s := NewStore(nuovoDB(t))

	// id 0: nessun ingaggio, comportamento storico.
	ver, err := s.PerLancio(0, accesso.Pieno)
	require.NoError(t, err)
	require.Zero(t, ver)

	// Un ingaggio in bozza (team "rosso") non è attivo: fail-closed, anche con
	// accesso pieno.
	v, err := s.Crea(reqValida(), "mario")
	require.NoError(t, err)
	_, err = s.PerLancio(v.ID, accesso.Pieno)
	require.Error(t, err, "un draft non è attivo: non vi si lega un run")

	// Approvato da un'altra persona diventa attivo (lo store ricarica la cache).
	_, ok, err := s.Approva(v.ID, "lucia")
	require.NoError(t, err)
	require.True(t, ok)

	// Attivo e visibile (accesso pieno): ritorna la versione con cui legarlo.
	ver, err = s.PerLancio(v.ID, accesso.Pieno)
	require.NoError(t, err)
	require.NotZero(t, ver)
	ig, err := s.Ingaggio(v.ID)
	require.NoError(t, err)
	require.Equal(t, ig.Versione, ver, "la versione è quella con cui decide la policy")

	// Visibile al suo team.
	ver, err = s.PerLancio(v.ID, accesso.PerTeam([]string{"rosso"}))
	require.NoError(t, err)
	require.NotZero(t, ver)

	// Non visibile a chi non vede quel team: non vi si lega (niente scansioni
	// sui bersagli autorizzati di un altro team).
	_, err = s.PerLancio(v.ID, accesso.PerTeam([]string{"blu"}))
	require.Error(t, err)

	// Store non collegato: fail-closed.
	var nilStore *Store
	_, err = nilStore.PerLancio(v.ID, accesso.Pieno)
	require.Error(t, err)
}
