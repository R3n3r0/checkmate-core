// Package docs incorpora nel binario la specifica OpenAPI dell'API REST
// (openapi.yaml), servita su GET /api/openapi.yaml. Le schede dei plugin
// stanno in docs/plugins (package plugindocs).
package docs

import _ "embed"

// OpenAPI è docs/openapi.yaml così com'è. test/openapi_test.go verifica che
// elenchi esattamente le route registrate nel router.
//
//go:embed openapi.yaml
var OpenAPI []byte
