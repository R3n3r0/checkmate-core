// Package notifier manda fuori dal sistema, lato server, le notifiche delle
// richieste di approvazione aperte dalla policy (services/approvals): un
// webhook generico, Slack, Microsoft Teams, PagerDuty o un'email.
//
// È il gemello lato server del plugin plugins/notify (che consegna allarmi e
// finding dentro un workflow), ma vive altrove perché costruisce un messaggio
// diverso — «una richiesta di approvazione è in attesa» — e perché il server
// gira in-process e fidato, fuori dal sandbox dei plugin. Per non duplicare la
// difesa SSRF riusa lo stesso livello di trasporto dei plugin:
//
//   - gli invii HTTP (webhook, Slack, Teams, PagerDuty) passano da
//     consegna.Client/Chiamata, costruiti sopra plugins/netguard: metadata
//     cloud e link-local sempre bloccati sull'IP risolto (anche dopo un DNS
//     rebinding o un redirect), niente proxy d'ambiente, niente redirect, con
//     gli errori già ripuliti da URL e segreti;
//   - l'email passa da netguard.Dialer, come fa inviaEmail in notify;
//   - i segreti (URL di Slack/Teams, routing key di PagerDuty, password SMTP)
//     non stanno mai nella config salvata: si indica il NOME di una variabile
//     d'ambiente e il valore si legge all'invio con consegna.Segreto.
//
// Differenza di modello di minaccia rispetto ai plugin: lì la destinazione la
// sceglie chi modifica un workflow, e un segreto va solo all'host a cui
// l'operatore l'ha legato (PLUGIN_SECRET_HOSTS, consegna.SegretoPer). Qui la
// destinazione la fissa un amministratore (middleware.SettingsAdmin), fidato a
// puntare dove vuole: non si richiede il legame segreto→host, ma netguard
// continua a bloccare i metadata cloud.
//
// La config si rilegge a ogni invio (Config, iniettata), così una modifica
// fatta dall'amministratore dalla console vale senza riavviare il server.
package notifier

import (
	"context"
	"fmt"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
)

// Snapshot sono i campi di una richiesta di approvazione che finiscono nel
// messaggio: nessun segreto. Il chiamante (services/approvals) ne passa una
// copia, non il *model.Approval, che può essere mutato dopo l'invio.
type Snapshot struct {
	ID         uint
	RunID      uint
	WorkflowID uint
	// Titolo descrive nodo e plugin ("Policy: <nodo> (<pluginID>)[, giro N]").
	Titolo string
	// Regola è l'ID della regola di policy ("db:3"); Motivo è il testo per
	// chi decide.
	Regola string
	Motivo string
	// Scade è la scadenza della richiesta (UTC).
	Scade time.Time
}

// Notificatore è ciò che services/approvals si aspetta dal notifier: così il
// pacchetto delle approvazioni non dipende dal trasporto. Gli invii sono
// non bloccanti dal punto di vista del chiamante (li lancia in goroutine) e
// gestiscono gli errori da sé (li registrano nel log, senza farli risalire).
type Notificatore interface {
	// NotificaApertura invia la notifica di una richiesta appena aperta.
	NotificaApertura(snap Snapshot)
	// NotificaPromemoria invia il promemoria prima della scadenza.
	NotificaPromemoria(snap Snapshot)
	// Promemoria dice se i promemoria sono attivi e, se sì, con quanto
	// anticipo sulla scadenza vanno mandati. Il controllo periodico delle
	// approvazioni lo usa per decidere se e cosa selezionare.
	Promemoria() (anticipo time.Duration, attivo bool)
}

// LeggiConfig ritorna la config in uso: viene riletta a ogni invio.
type LeggiConfig func() (Config, error)

// Notifier implementa Notificatore sopra il trasparto condiviso.
type Notifier struct {
	// Config rilegge la config salvata (services/settings) a ogni invio.
	Config LeggiConfig
	// BaseURL è l'indirizzo pubblico della console (approvalService.BaseURL),
	// senza "/" finale; vuoto = niente link, si cita solo l'ID.
	BaseURL string
	now     func() time.Time
}

// Nuovo crea il notifier. leggi non può essere nil.
func Nuovo(leggi LeggiConfig, baseURL string) *Notifier {
	return &Notifier{Config: leggi, BaseURL: baseURL, now: func() time.Time { return time.Now().UTC() }}
}

// Promemoria implementa Notificatore.
func (n *Notifier) Promemoria() (time.Duration, bool) {
	cfg, err := n.Config()
	if err != nil || !cfg.Enabled || !cfg.Reminder {
		return 0, false
	}
	return cfg.anticipoPromemoria(), true
}

// NotificaApertura implementa Notificatore.
func (n *Notifier) NotificaApertura(snap Snapshot) { n.invia(snap, eventoApertura) }

// NotificaPromemoria implementa Notificatore.
func (n *Notifier) NotificaPromemoria(snap Snapshot) { n.invia(snap, eventoPromemoria) }

// evento distingue cosa si sta notificando.
type evento int

const (
	eventoApertura evento = iota
	eventoPromemoria
	eventoProva
)

// invia rilegge la config, controlla che l'evento sia abilitato e consegna.
// Un errore non risale: si registra nel log, con la destinazione ridotta a
// schema e host (netguard.Oscura) e senza segreti.
func (n *Notifier) invia(snap Snapshot, ev evento) {
	cfg, err := n.Config()
	if err != nil {
		logger.LogErrorWithLine(err, "notifica di approvazione: lettura della configurazione")
		return
	}
	if !cfg.Enabled {
		return
	}
	if ev == eventoApertura && !cfg.OnOpen {
		return
	}
	if ev == eventoPromemoria && !cfg.Reminder {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout())
	defer cancel()
	if _, err := n.consegna(ctx, cfg, snap, ev); err != nil {
		logger.LogInfo(fmt.Sprintf("notifica di approvazione (richiesta %d, canale %s) non riuscita: %s",
			snap.ID, cfg.Channel, err.Error()))
	}
}

// consegna costruisce il corpo per il canale e lo invia. Ritorna la
// destinazione oscurata (per l'esito e per i log) e l'errore, già senza URL
// né segreti.
func (n *Notifier) consegna(ctx context.Context, cfg Config, snap Snapshot, ev evento) (string, error) {
	m := n.componi(snap, ev)
	switch cfg.Channel {
	case CanaleWebhook, CanaleSlack, CanaleTeams:
		return n.inviaWebhookLike(ctx, cfg, m)
	case CanalePagerDuty:
		return n.inviaPagerDuty(ctx, cfg, m)
	case CanaleEmail:
		return n.inviaEmail(ctx, cfg, m)
	}
	return "", fmt.Errorf("canale %q sconosciuto", cfg.Channel)
}

func (n *Notifier) ora() time.Time {
	if n.now != nil {
		return n.now()
	}
	return time.Now().UTC()
}

// oscura riduce una URL a schema e host per citarla senza esporre segreti.
func oscura(u string) string { return netguard.Oscura(u) }
