package flow

// Stato persistente dei nodi e contesto asset_meta.
//
// L'engine resta puro: chiama i ganci Opzioni.PrimaDelNodo e
// Opzioni.DopoIlNodo, e qui il service li riempie leggendo il manifest del
// plugin. Prima di ogni nodo decide la policy (policy.go). Solo un plugin che dichiara Manifest.State riceve e scrive lo
// stato; solo uno che chiede plugincontract.ContextAssetMeta riceve i
// metadati degli host. Gli altri non vedono nulla di nuovo.

import (
	"context"
	"errors"
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
)

// ErrStatoNonTrovato: il nodo non ha uno stato salvato (404).
var ErrStatoNonTrovato = errors.New("il nodo non ha uno stato salvato")

// maxVisite limita quanti valori si guardano negli ingressi di un nodo per
// trovarne gli host: un ingresso enorme non deve costare più del nodo. È lo
// stesso tetto della visita della config (services/policy/nodo).
const maxVisite = nodo.MaxVisite

// maxProfondita è fino a che livello di annidamento si cercano gli host.
const maxProfondita = nodo.MaxProfondita

// ganci ritorna i ganci dell'engine per il run runID del workflow wfID,
// nell'ambito dei suoi parametri: lo stato di un nodo è separato per ambito.
// ambito si rilegge a ogni lettura e scrittura: un riallineamento degli
// ambiti a run in corso cambia anche quello del run. Le decisioni della
// policy vanno in decisioni, per nodo e giro.
func (s *Service) ganci(wfID, runID uint, ambito func() string, decisioni *decisioniDelRun) (
	prima func(context.Context, model.Node, string, *plugincontract.Input) error,
	dopo func(context.Context, model.Node, string, *plugincontract.Output) error,
) {
	prima = func(ctx context.Context, n model.Node, iterazione string, in *plugincontract.Input) error {
		e, ok := s.registry.Get(n.PluginID)
		// Le chiavi della config prendono i nomi dello schema prima della
		// policy e del plugin (nodo.ChiaviCanoniche): "HOST" o "hoſt"
		// arriverebbero al campo host del plugin senza che la policy le
		// legga come bersaglio. Una chiave doppia ferma il nodo.
		if ok {
			cfg, err := nodo.ChiaviCanoniche(in.Config, e.Manifest.ConfigSchema)
			if err != nil {
				return err
			}
			in.Config = cfg
		}
		regole := s.regole()
		// Gli ingressi servono alla policy, se una regola guarda i bersagli
		// (nodo.ValoriDegliIngressi, che li legge con policy.BersaglioDi), e
		// a chi chiede i metadati degli asset (HostDegliIngressi, con
		// plugincontract.HostOf come i finding): due letture diverse, perché
		// la policy non può scartare un valore ambiguo e i metadati sì, e
		// nessuna se non servono a nessuno.
		vuoleMeta := ok && e.Manifest.WantsContext(plugincontract.ContextAssetMeta)
		var ingressi []nodo.Valore
		var incompleti bool
		// Un run legato a un ingaggio ne vuole il perimetro imposto anche sui
		// bersagli che arrivano dagli ingressi, non solo su quelli della
		// config, altrimenti un nodo a valle li aggirerebbe.
		run, inRun := runctx.RunDi(ctx)
		conIngaggio := inRun && run.IngaggioID != 0 && s.ingaggi != nil
		scriveFuori := ok && e.Manifest.HasEffect(plugincontract.EffectWritesExternal)
		// Un plugin che scrive fuori (writes:external: ticket, SIEM,
		// notifiche) si collega al suo base_url della config, che resta
		// controllato; i suoi ingressi sono finding da inoltrare, non
		// bersagli: leggerli negava le catene scansione → ticket.
		if (regole.GuardaBersagli() || conIngaggio) && !scriveFuori {
			ingressi, incompleti = nodo.ValoriDegliIngressi(in.Data, in.Config)
		}

		// La policy: le regole delle variabili (PLUGIN_SECRET_TEAMS), quelle
		// del DB (s.regole) e lo stadio dell'ingaggio (s.risolviIngaggio) per
		// un run legato. La decisione si registra anche quando nega.
		d, motivo, rc, raccolti := decidiNodoConBersagli(ctx, regole, s.risolviIngaggio, s.adesso(), wfID, n, e, in.Config, ingressi, incompleti)
		registrata := d
		registrata.Motivo = motivo
		if d.Esito == policy.EsitoApprovazione {
			// Una regola chiede un'approvazione (passo 7): il nodo parte
			// solo con una richiesta approvata per questo nodo, giro e
			// richiesta di policy; altrimenti aspetta (il run va WAITING) o
			// fallisce (rifiutata, scaduta). La decisione si rifà a ogni
			// prosecuzione: se ora nega, nega.
			appr, err := s.approvazioneDelNodo(ctx, d, motivo, n, iterazione, e, in, rc, raccolti)
			decisioni.registra(n.ID, iterazione, registrata, appr)
			if err != nil {
				return err
			}
		} else {
			decisioni.registra(n.ID, iterazione, registrata, nil)
			s.annullaApprovazione(ctx, decisioni, n, iterazione, d)
			if err := esitoDelNodo(d); err != nil {
				return err
			}
		}
		// Gli ambiti della decisione vanno a netguard per le connessioni
		// del plugin (passo 6b): quelle che decide da sé, oltre ai bersagli
		// dichiarati. Li mette solo l'host. Un nodo approvato parte con
		// quelli del controllo dei bersagli.
		in.NetScope = nodo.NetScope(consentita(d))
		if !ok {
			return nil
		}
		if e.Manifest.State {
			st, err := s.leggiStato(wfID, ambito(), n)
			if err != nil {
				// Il messaggio del database resta nel log dell'host.
				logger.LogErrorWithLine(err, fmt.Sprintf("run %d: lettura dello stato del nodo %d", runID, n.ID))
				return fmt.Errorf("lettura dello stato del nodo fallita")
			}
			in.State = st
		}
		if vuoleMeta {
			hosts, _ := HostDegliIngressi(in.Data, plugincontract.MaxAssetMetaHosts)
			meta, err := s.metaDegliIngressi(hosts, runctx.PerimetroDi(ctx))
			if err != nil {
				logger.LogErrorWithLine(err, fmt.Sprintf("run %d: lettura dei metadati degli asset per il nodo %d", runID, n.ID))
				return fmt.Errorf("lettura dei metadati degli asset fallita")
			}
			in.AssetMeta = meta
		}
		return ctx.Err()
	}
	dopo = func(_ context.Context, n model.Node, iterazione string, out *plugincontract.Output) error {
		st := out.State
		// Lo stato non va mai nell'esito del run né ai nodi a valle.
		out.State = nil
		if len(st) == 0 {
			return nil
		}
		e, ok := s.registry.Get(n.PluginID)
		if !ok || !e.Manifest.State {
			return fmt.Errorf("il plugin restituisce uno stato senza dichiararlo nel manifest (state)")
		}
		if iterazione != "" {
			return fmt.Errorf("lo stato è in sola lettura dentro un ciclo: va scritto da un nodo fuori dal ciclo (dopo collect)")
		}
		return s.scriviStato(wfID, runID, ambito(), n, st)
	}
	return prima, dopo
}
