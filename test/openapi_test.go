package test

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/docs"
	"gopkg.in/yaml.v3"
)

// fuoriSpecifica sono le route che non fanno parte dell'API: la console
// (la SPA e i suoi asset) e l'interfaccia Swagger.
var fuoriSpecifica = map[string]bool{
	"GET /":                  true,
	"GET /assets/{filepath}": true,
	"GET /docs/{any}":        true,
}

var parametroGin = regexp.MustCompile(`[:*]([A-Za-z0-9_]+)`)

// TestOpenAPICopreLeRoute: ogni route registrata nel router compare in
// docs/openapi.yaml con lo stesso metodo, e la specifica non descrive route
// che non esistono. Così la specifica non può restare indietro.
func TestOpenAPICopreLeRoute(t *testing.T) {
	router, _, _ := setupFindingsRouter(t, &scanFinti{})

	var spec struct {
		OpenAPI string                            `yaml:"openapi"`
		Paths   map[string]map[string]interface{} `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(docs.OpenAPI, &spec))
	require.Equal(t, "3.1.0", spec.OpenAPI)

	metodi := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true}
	nellaSpec := map[string]bool{}
	for p, ops := range spec.Paths {
		for m := range ops {
			if metodi[m] {
				nellaSpec[strings.ToUpper(m)+" "+p] = true
			}
		}
	}

	registrate := map[string]bool{}
	for _, r := range router.Routes() {
		chiave := r.Method + " " + parametroGin.ReplaceAllString(r.Path, "{$1}")
		if fuoriSpecifica[chiave] {
			continue
		}
		registrate[chiave] = true
	}
	require.NotEmpty(t, registrate)

	var mancanti, inventate []string
	for k := range registrate {
		if !nellaSpec[k] {
			mancanti = append(mancanti, k)
		}
	}
	for k := range nellaSpec {
		if !registrate[k] {
			inventate = append(inventate, k)
		}
	}
	sort.Strings(mancanti)
	sort.Strings(inventate)
	assert.Empty(t, mancanti, "route registrate ma assenti da docs/openapi.yaml")
	assert.Empty(t, inventate, "route in docs/openapi.yaml che il router non registra")

	// I riferimenti interni puntano a componenti che esistono.
	var tutto map[string]any
	require.NoError(t, yaml.Unmarshal(docs.OpenAPI, &tutto))
	comp, _ := tutto["components"].(map[string]any)
	for _, m := range regexp.MustCompile(`\$ref: '#/components/(\w+)/(\w+)'`).FindAllStringSubmatch(string(docs.OpenAPI), -1) {
		sezione, _ := comp[m[1]].(map[string]any)
		_, ok := sezione[m[2]]
		assert.True(t, ok, "riferimento a un componente inesistente: %s/%s", m[1], m[2])
	}
}

// TestOpenAPIServita: la specifica è servita su /api/openapi.yaml, con le
// regole d'accesso di /api.
func TestOpenAPIServita(t *testing.T) {
	t.Setenv("API_TOKEN", "spec-op")
	router, _, _ := setupFindingsRouter(t, &scanFinti{})
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/openapi.yaml", nil, nil).Code)
	w := call(router, http.MethodGet, "/api/openapi.yaml", nil, map[string]string{"Authorization": "Bearer spec-op"})
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "application/yaml"))
	assert.Equal(t, string(docs.OpenAPI), w.Body.String())
}
