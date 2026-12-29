package metrics

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scritto(t *testing.T, r *Registro) string {
	t.Helper()
	var b bytes.Buffer
	require.NoError(t, r.Scrivi(&b))
	return b.String()
}

// TestContatore: formato, ordine stabile delle serie ed escape delle label.
func TestContatore(t *testing.T) {
	r := NuovoRegistro()
	c := r.NuovoContatore("x_total", "Prova\ncon a capo.", "a", "b")
	c.Inc("2", `vir"go\la`)
	c.Add(2.5, "1", "uno")
	c.Add(-3, "1", "uno") // un contatore non scende
	assert.Equal(t, 2.5, c.Valore("1", "uno"))
	assert.Equal(t,
		"# HELP x_total Prova\\ncon a capo.\n# TYPE x_total counter\n"+
			`x_total{a="1",b="uno"} 2.5`+"\n"+
			`x_total{a="2",b="vir\"go\\la"} 1`+"\n",
		scritto(t, r))
	assert.Panics(t, func() { c.Inc("solo uno") }, "il numero di label è un errore di programmazione")
}

// TestIstogramma: bucket cumulativi, +Inf, somma e conteggio.
func TestIstogramma(t *testing.T) {
	r := NuovoRegistro()
	h := r.NuovoIstogramma("d_seconds", "Durata.", []float64{5, 1}, "s")
	for _, v := range []float64{0.5, 1, 3, 10} {
		h.Osserva(v, "ok")
	}
	assert.EqualValues(t, 4, h.Conteggio("ok"))
	assert.Equal(t, strings.Join([]string{
		"# HELP d_seconds Durata.",
		"# TYPE d_seconds histogram",
		`d_seconds_bucket{s="ok",le="1"} 2`,
		`d_seconds_bucket{s="ok",le="5"} 3`,
		`d_seconds_bucket{s="ok",le="+Inf"} 4`,
		`d_seconds_sum{s="ok"} 14.5`,
		`d_seconds_count{s="ok"} 4`,
	}, "\n")+"\n", scritto(t, r))
}

// TestTettoSerie: oltre maxSerie le serie nuove confluiscono in "other".
func TestTettoSerie(t *testing.T) {
	r := NuovoRegistro()
	c := r.NuovoContatore("y_total", "Prova.", "k")
	for i := 0; i < maxSerie+50; i++ {
		c.Inc(strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune(i)))
	}
	assert.Equal(t, 50.0, c.Valore(altro))
	assert.LessOrEqual(t, strings.Count(scritto(t, r), "\ny_total{"), maxSerie+1)
}

// TestScriviCampioni: gauge e contatori calcolati da fuori.
func TestScriviCampioni(t *testing.T) {
	var b bytes.Buffer
	require.NoError(t, ScriviGauge(&b, "g", "G.", nil, []Campione{{Valore: 3}}))
	require.NoError(t, ScriviContatore(&b, "c_total", "C.", []string{"s"}, []Campione{{Valori: []string{"OK"}, Valore: 7}}))
	assert.Equal(t, "# HELP g G.\n# TYPE g gauge\ng 3\n# HELP c_total C.\n# TYPE c_total counter\nc_total{s=\"OK\"} 7\n", b.String())

	g := NuovoGauge("e", "E.", func() ([]Campione, error) { return nil, errors.New("db giù") })
	b.Reset()
	require.Error(t, g.Scrivi(&b))
	assert.Empty(t, b.String(), "un gauge che fallisce non scrive mezza famiglia")
}

// TestOrigine: il segno d'origine dei run nel contesto.
func TestOrigine(t *testing.T) {
	assert.Equal(t, OrigineManuale, OrigineDi(context.Background()))
	assert.Equal(t, OrigineCron, OrigineDi(ConOrigine(context.Background(), OrigineCron)))
}

// TestMetricheServer: le metriche del server sono registrate col nome giusto.
func TestMetricheServer(t *testing.T) {
	out := scritto(t, Predefinito)
	for _, nome := range []string{
		"checkmate_runs_finished_total", "checkmate_run_duration_seconds", "checkmate_node_executions_total",
		"checkmate_plugin_sandbox_failures_total", "checkmate_http_requests_total", "checkmate_http_request_duration_seconds",
	} {
		assert.Contains(t, out, "# TYPE "+nome+" ")
	}
}
