package startup

import (
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type InitServiceImpl struct {
	Db        *gorm.DB
	Router    *gin.Engine
	Registry  *pluginhost.Registry
	scheduler *flow.Scheduler
	// fermaScadenze ferma il controllo periodico dei rischi accettati.
	fermaScadenze func()
	// fermaApprovazioni ferma il controllo periodico delle approvazioni.
	fermaApprovazioni func()
	fermaPulizia      func()
	fermaPolicy       func()
	// fermaIngaggi ferma il controllo periodico degli ingaggi.
	fermaIngaggi func()
}

func NewInitServiceImpl(Db *gorm.DB, Router *gin.Engine, Registry *pluginhost.Registry) InitService {
	return &InitServiceImpl{
		Db:       Db,
		Router:   Router,
		Registry: Registry,
	}
}

// InitRoute monta i controlli d'accesso, i servizi e le route della console
// nell'ordine storico. Ogni fase è un helper contiguo: i controlli d'accesso
// vanno registrati prima delle route (gin applica Use solo a quelle aggiunte
// dopo), e le dipendenze passano fra le fasi come parametri e ritorni espliciti.
func (m *InitServiceImpl) InitRoute() {
	guard, cifratore, apiKeys, authService := m.configuraSicurezza()
	auditStore := m.configuraMiddleware(guard)
	routerService := m.configuraRotteBase(guard, authService, apiKeys)
	pluginService := m.configuraPlugin()
	es := m.costruisciEsecutori(auditStore)
	settingsStore, baseURL, notificatore, esecutore := m.configuraEsecutoreELLM(cifratore, es, routerService, guard, pluginService)
	flowService, workflowController := m.configuraFlow(esecutore, routerService, guard, es)
	m.configuraPolicy(flowService, routerService, guard, es)
	m.configuraIngaggi(flowService, routerService, guard, es, workflowController)
	m.configuraApprovazioni(cifratore, baseURL, notificatore, flowService, routerService, guard, es)
	m.configuraScheduler(flowService, routerService, guard, es, settingsStore)
	m.configuraFinding(flowService, routerService, guard, es, settingsStore, auditStore)
}
