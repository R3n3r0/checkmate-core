package main

import "text/template"

// I template usano [[ ]] come delimitatori: il codice Go generato contiene
// letterali composti come []map[string]any{{...}}, che con i delimitatori di
// default verrebbero letti come azioni del template.

func mustTemplate(name, text string) *template.Template {
	return template.Must(template.New(name).Delims("[[", "]]").Parse(text))
}
