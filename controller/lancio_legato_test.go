package controller

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/services/accesso"
)

// fakeIngaggi è un IngaggiPerLancio di prova: ritorna una versione o un
// errore, e ricorda l'id e l'accesso con cui è stato chiamato.
type fakeIngaggi struct {
	ver    uint
	err    error
	gotID  uint
	gotAcc accesso.Accesso
}

func (f *fakeIngaggi) PerLancio(id uint, acc accesso.Accesso) (uint, error) {
	f.gotID, f.gotAcc = id, acc
	return f.ver, f.err
}

// TestLancioLegato: il lancio di un run si lega all'ingaggio solo quando
// ingaggio_id != 0, prendendo la versione dal resolver; un errore del resolver
// (ingaggio non attivo o non visibile) o uno store non collegato fermano il
// lancio, fail-closed (docs/DESIGN-AUDIT-PRODOTTO.md §1.6).
func TestLancioLegato(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := func() *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/api/workflows/1/run", nil)
		return c
	}

	// ingaggio_id 0: nessun legame, nessun errore, nemmeno se lo store c'è.
	f := &fakeIngaggi{ver: 9}
	l, err := lancioLegato(ctx(), f, 0)
	require.NoError(t, err)
	require.Zero(t, l.IngaggioID)
	require.Zero(t, l.IngaggioVersione)
	require.Zero(t, f.gotID, "con ingaggio_id 0 il resolver non va chiamato")

	// Risolto: id e versione entrano nel lancio.
	f = &fakeIngaggi{ver: 7}
	l, err = lancioLegato(ctx(), f, 42)
	require.NoError(t, err)
	require.Equal(t, uint(42), l.IngaggioID)
	require.Equal(t, uint(7), l.IngaggioVersione)
	require.Equal(t, uint(42), f.gotID)

	// Errore del resolver (non attivo / non visibile): il lancio non parte.
	_, err = lancioLegato(ctx(), &fakeIngaggi{err: errors.New("ingaggio non attivo")}, 42)
	require.Error(t, err)

	// Store non collegato ma ingaggio_id richiesto: fail-closed.
	_, err = lancioLegato(ctx(), nil, 42)
	require.Error(t, err)
}
