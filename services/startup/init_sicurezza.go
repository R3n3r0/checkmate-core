package startup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"go-va-continous-scanner/config"
	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/repository"
	"go-va-continous-scanner/routes"
	"go-va-continous-scanner/services/apikeys"
	"go-va-continous-scanner/services/audit"
	"go-va-continous-scanner/services/auth"
	db_helper2 "go-va-continous-scanner/services/db_helper"
	"go-va-continous-scanner/services/host"
	"go-va-continous-scanner/services/port_enable"
	"go-va-continous-scanner/services/port_service"
	"go-va-continous-scanner/services/settings"
)

// configuraSicurezza prepara il guard, il cifratore dei segreti, i token API e
// l'eventuale SSO OIDC. Il cifratore (CHECKMATE_SECRET_KEY o secret.key) cifra
// le impostazioni, i token dell'IdP nelle sessioni e deriva le chiavi dei link
// di approvazione e delle evidenze.
func (m *InitServiceImpl) configuraSicurezza() (middleware.Config, *settings.Cifratore, *apikeys.Store, *auth.Service) {
	oidcCfg, err := auth.ConfigFromEnv()
	logger.LogErrorAndBlock(err, "configurazione OIDC non valida")
	bindHost := middleware.BindHost()
	guard, err := middleware.FromEnv(bindHost, oidcCfg != nil)
	logger.LogErrorAndBlock(err, "configurazione di sicurezza non valida")
	keyFile := helper.GetEnv(settings.EnvSecretKeyFile)
	// Sorgente di chiave esplicita: CHECKMATE_SECRET_KEY (il valore) o
	// CHECKMATE_SECRET_KEY_FILE (un percorso stabile scelto dall'operatore).
	chiaveEsplicita := helper.GetEnv(settings.EnvSecretKey) != "" || keyFile != ""
	if keyFile == "" {
		keyFile = filepath.Join(config.DataDir(), settings.NomeFileChiave)
	}
	// Con MySQL/Postgres la directory dei dati è la CWD del processo
	// (config.DataDir ritorna "."). Se nessuna sorgente di chiave è esplicita
	// e secret.key non esiste ancora, generarne uno al primo segreto lo
	// legherebbe alla CWD: un riavvio con CWD diversa non lo troverebbe, ne
	// genererebbe un altro e renderebbe illeggibili tutti i segreti cifrati
	// (chiave LLM, token OIDC di sessione, link di approvazione). Meglio
	// fermarsi e chiedere una chiave o un percorso stabile, invece di
	// generare in silenzio. Con SQLite la directory è quella del file del
	// database, quindi stabile, e questo controllo non scatta. Nell'immagine
	// Docker CHECKMATE_SECRET_KEY_FILE è sempre impostato, quindi nemmeno lì.
	if !chiaveEsplicita && config.DataDirSuCWD() {
		if _, err := os.Stat(keyFile); errors.Is(err, fs.ErrNotExist) {
			logger.LogErrorAndBlock(
				fmt.Errorf("con DB_TYPE=%s e nessuna chiave esplicita il file %q si risolve sulla directory di lavoro: un riavvio con CWD diversa rigenererebbe la chiave e renderebbe illeggibili i segreti cifrati. Imposta %s (openssl rand -base64 32) oppure %s a un percorso assoluto e stabile",
					helper.GetEnv("DB_TYPE"), keyFile, settings.EnvSecretKey, settings.EnvSecretKeyFile),
				"chiave di cifratura dei segreti non configurata in modo stabile")
		}
	}
	cifratore := settings.NuovoCifratore(helper.GetEnv(settings.EnvSecretKey), keyFile)
	logger.LogErrorAndBlock(cifratore.VerificaAmbiente(), "CHECKMATE_SECRET_KEY non valida")
	// Token API creati dalla console, con ruolo, scadenza e team propri.
	apiKeys := apikeys.NewStore(m.Db)
	guard.APIKeys = func(token string) (middleware.Principal, bool) {
		k, ok := apiKeys.Risolvi(token)
		if !ok {
			return middleware.Principal{}, false
		}
		return middleware.Principal{
			Role: k.Role, Subject: fmt.Sprintf("api-key:%d", k.ID), Name: k.Name, KeyID: k.ID,
			KeyCreatedBy: k.CreatedBy,
			PerTeam:      k.PerTeam, Teams: apikeys.Teams(k),
		}, true
	}
	var authService *auth.Service
	if oidcCfg != nil {
		logger.LogErrorAndBlock(checkOIDCDeployment(oidcCfg, bindHost, guard.AllowedHosts), "configurazione OIDC non valida")
		authService = auth.New(m.Db, oidcCfg).ConCifratore(cifratore)
		guard.Sessions = authService.Resolve
		logger.LogInfo(fmt.Sprintf("SSO OIDC attivo: issuer %s, callback %s", oidcCfg.Issuer, oidcCfg.RedirectURL))
		if !oidcCfg.SecureCookies() {
			logger.LogInfo("SSO in sviluppo: console in http su loopback, cookie di sessione senza Secure né prefisso __Host-")
		}
		// La discovery non blocca l'avvio: se l'IdP non risponde ora, il
		// primo /auth/login riprova.
		go func() {
			if err := authService.Provider.Discover(); err != nil {
				logger.LogErrorWithLine(err, "discovery OIDC: si riproverà al primo login")
			}
		}()
	}
	if !guard.AuthRequired() {
		logger.LogInfo("API_TOKEN e SSO non impostati: API senza autenticazione, raggiungibile solo da questa macchina")
	}
	return guard, cifratore, apiKeys, authService
}

// configuraMiddleware registra lo store di audit e la catena di middleware.
// Audit sta prima di Guard: registra anche le richieste che Guard rifiuta (vedi
// middleware.Audit). HTTPMetrics per primo: conta anche le richieste rifiutate
// da Guard.
func (m *InitServiceImpl) configuraMiddleware(guard middleware.Config) *audit.Store {
	auditStore := audit.NewStore(m.Db)
	// Rate limiting per principal sugli endpoint che avviano esecuzioni e sulla
	// prova LLM (vedi middleware.RateLimit): RATE_LIMIT_AVVII_PER_MINUTO
	// gettoni al minuto (default rateLimitAvviiDefault, 0 = disattivato per i
	// test), con un burst pari a RATE_LIMIT_AVVII_BURST o al valore al minuto.
	rlCfg := middleware.RateLimitConfig{
		PerMinuto: leggiInteroEnv("RATE_LIMIT_AVVII_PER_MINUTO", rateLimitAvviiDefault, 0, 100000),
		Burst:     leggiInteroEnv("RATE_LIMIT_AVVII_BURST", 0, 0, 100000),
		Applica:   middleware.AvviaEsecuzione,
	}
	m.Router.Use(
		middleware.HTTPMetrics(),
		middleware.SecurityHeaders(),
		middleware.BodyLimit("/api/plugins/install"),
		middleware.Audit(guard, auditStore.Record),
		middleware.Guard(guard),
		// Dopo Guard, che riconosce chi chiede: il rate limiting conta per
		// principal, e chi lavora per team non arriva alle risorse degli altri
		// team nemmeno con l'ID.
		middleware.RateLimit(rlCfg),
		controller.PerimetroTeam(m.Db),
	)
	return auditStore
}

// configuraRotteBase crea il servizio delle route e registra swagger, auth,
// accessi, host, servizi e abilitazioni di porta.
func (m *InitServiceImpl) configuraRotteBase(guard middleware.Config, authService *auth.Service, apiKeys *apikeys.Store) routes.RouteService {
	filter := db_helper2.NewFilterService(m.Db)
	hostRepository := repository.NewHostRepositoryImpl(m.Db, filter)
	ServiceRepository := repository.NewServiceRepositoryImpl(m.Db, filter)
	PortEnableRepository := repository.NewPortEnableRepositoryImpl(m.Db, filter)
	serviceSerivce := port_service.NewServiceServiceImpl(ServiceRepository)
	PortEnableSerivce := port_enable.NewPortEnableServiceImpl(PortEnableRepository)
	serviceHost := host.NewHostServiceImpl(hostRepository)
	HostController := controller.NewHostController(serviceHost)
	Servicecontroller := controller.NewServiceController(serviceSerivce)
	PortEnableController := controller.NewPortEnableController(PortEnableSerivce)
	routerService := routes.NewRouteServiceImpl(m.Router)
	routerService.SwaggerRoute()
	routerService.AuthRoute(controller.NewAuthController(authService, guard))
	routerService.AccessRoute(controller.NewAccessController(apiKeys, authService, guard))
	routerService.HostRoute(HostController)
	routerService.ServiceRoute(Servicecontroller)
	routerService.PortEnableRoute(PortEnableController)
	return routerService
}
