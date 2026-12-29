package plugincontract

// Category classifica il plugin. Sostituisce le vecchie tabelle hardcoded
// (Scan/HealthCheck/Exploit): la categoria è un attributo del plugin, non una
// tabella a sé.
type Category string

const (
	CategoryScan        Category = "scan"
	CategoryHealthcheck Category = "healthcheck"
	CategoryExploit     Category = "exploit"
	CategoryWebAppScan  Category = "webappscan"
	CategoryInventory   Category = "inventory" // import di asset/baseline
	CategoryDiff        Category = "diff"      // confronto rispetto a un baseline
	CategoryAlert       Category = "alert"     // notifica/allarme
	CategoryLLM         Category = "llm"       // nodo LLM che instrada dinamicamente
	// CategoryTransform sono i nodi di elaborazione: non scansionano nulla, ma
	// adattano i dati fra un plugin e l'altro (estrazione, rinomina, filtro,
	// unione, valori fissi). Sono ciò che permette di collegare due plugin utili
	// che da soli non combacerebbero.
	CategoryTransform Category = "transform"
)
