package plugincontract

// Effect è un effetto che un plugin dichiara in Manifest.Effects.
type Effect string

// Effetti che un plugin può dichiarare. La semantica completa è in
// docs/plugin-dev/02-contract.md (Effetti).
const (
	// EffectNetPublic: si collega a servizi pubblici (API come NVD, GitHub,
	// Shodan, feed) o a host scelti dalla config che possono essere
	// pubblici.
	EffectNetPublic Effect = "net:public"
	// EffectNetPrivate: può collegarsi a host di reti private o interne.
	// Lo dichiara ogni plugin che si collega a host, URL o IP scelti dalla
	// config o dagli ingressi, e chi parla con sistemi interni (Jira
	// on-prem, LDAP, WinRM, API di Kubernetes, registry, SIEM). Un plugin
	// che parla solo con API pubbliche a host fisso non lo dichiara.
	EffectNetPrivate Effect = "net:private"
	// EffectIntrusive: può disturbare il bersaglio o lasciare tracce oltre
	// a una normale richiesta: scansione di porte, forza bruta di percorsi,
	// scanner attivi, tentativi di login, enumerazione aggressiva, molte
	// richieste. Leggere un certificato, una pagina, gli header, un record
	// DNS o un banner non lo è.
	EffectIntrusive Effect = "intrusive"
	// EffectReadsAllData: legge i dati di altri workflow dal database
	// dell'host (finding, run, inventario, asset, relazioni). Solo i nodi
	// integrati possono farlo davvero; un plugin che lo dichiara viene
	// trattato come loro (vedi services/accesso.NodiDiTutti).
	EffectReadsAllData Effect = "reads:all-data"
	// EffectWritesExternal: crea o modifica qualcosa fuori dall'host:
	// ticket, issue, pull request, notifiche (email, Slack, webhook), invii
	// a SIEM, DefectDojo, piattaforme CTI.
	EffectWritesExternal Effect = "writes:external"
	// EffectSecrets: legge segreti, dai campi *_env della config o da
	// variabili d'ambiente fisse (chiavi API dei provider, token).
	EffectSecrets Effect = "secrets"
	// EffectNone: nessun effetto esterno (trasformazioni pure, nodi
	// locali). Non si combina con gli altri: insieme a un altro effetto
	// l'host lo scarta.
	EffectNone Effect = "none"
)

// EffettiNoti sono gli effetti che l'host conosce, nell'ordine in cui li
// mostra.
var EffettiNoti = []Effect{
	EffectNetPublic, EffectNetPrivate, EffectIntrusive,
	EffectReadsAllData, EffectWritesExternal, EffectSecrets, EffectNone,
}

// effettiPrudenti sono gli effetti di un plugin che non dichiara Effects:
// può collegarsi ovunque e disturbare il bersaglio. Non legge i dati di
// tutti, non scrive fuori e non legge segreti: quelli passano comunque da
// controlli che non si fidano del manifest (sandbox, segreti.Legato).
var effettiPrudenti = []Effect{EffectNetPublic, EffectNetPrivate, EffectIntrusive}

// Known dice se e è un effetto che l'host conosce.
func (e Effect) Known() bool {
	for _, n := range EffettiNoti {
		if e == n {
			return true
		}
	}
	return false
}

// EffectsDeclared dice se il manifest dichiara almeno un effetto.
func (m Manifest) EffectsDeclared() bool {
	return len(m.Effects) > 0
}

// HasEffect dice se il plugin ha l'effetto e. Se il manifest non dichiara
// Effects vale il default prudente: net:public, net:private e intrusive sì,
// gli altri no. EffectNone non si "ha": HasEffect(EffectNone) è vero solo
// se il manifest lo dichiara.
func (m Manifest) HasEffect(e Effect) bool {
	effetti := m.Effects
	if !m.EffectsDeclared() {
		effetti = effettiPrudenti
	}
	for _, v := range effetti {
		if v == e {
			return true
		}
	}
	return false
}
