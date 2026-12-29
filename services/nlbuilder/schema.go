package nlbuilder

import "encoding/json"

// schemaRisposta è lo schema dello structured output. La config del nodo
// viaggia come stringa JSON (config_json): lo structured output stretto
// vuole oggetti chiusi, e la forma della config dipende dal plugin.
func schemaRisposta(ids []string) json.RawMessage {
	str := map[string]any{"type": "string"}
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"name", "nodes", "edges", "cron", "notes"},
		"properties": map[string]any{
			"name": str,
			"nodes": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"key", "name", "plugin_id", "config_json"},
					"properties": map[string]any{
						"key":         str,
						"name":        str,
						"plugin_id":   map[string]any{"type": "string", "enum": ids},
						"config_json": str,
					},
				},
			},
			"edges": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"from_key", "from_port", "to_key", "to_port"},
					"properties": map[string]any{
						"from_key": str, "from_port": str, "to_key": str, "to_port": str,
					},
				},
			},
			"cron":  str,
			"notes": str,
		},
	}
	b, _ := json.Marshal(schema)
	return b
}
