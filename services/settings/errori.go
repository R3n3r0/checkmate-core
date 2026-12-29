package settings

// MessaggioErrore estrae il messaggio da una risposta d'errore in stile
// OpenAI (error.message, o error se è una stringa): vuoto se il body non ne
// ha uno. Lo usano gli altri client dell'endpoint LLM (services/nlbuilder).
func MessaggioErrore(body []byte) string { return messaggioErrore(body) }

// Ripulisci toglie la chiave API e i caratteri di controllo dal messaggio
// d'errore di un endpoint, e lo tronca: è il testo che può arrivare alla
// console.
func Ripulisci(msg, key string) string { return ripulisci(msg, key) }
