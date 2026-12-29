// Package policy raccoglie in un posto solo le regole che decidono verso
// quali bersagli un nodo, un'AI o un segreto possono andare. Il disegno e la
// migrazione a passi sono in docs/DESIGN-POLICY.md.
//
// Per ora (passo 1 della migrazione) contiene due cose che prima erano
// copiate in punti diversi:
//
//   - bersagli.go: il vocabolario dei nomi di campo che indicano un
//     bersaglio, con cui agente, nlbuilder e flow riconoscono gli host
//     nella config e negli ingressi, e la lettura dell'annotazione
//     "x-target" del ConfigSchema (§3.2);
//   - modelli.go: i modelli di host (nome esatto, *.dominio, indirizzo,
//     rete, "*") dei legami segreto-host di plugins/segreti e del
//     perimetro dell'agente.
//
// Dal passo 3 contiene anche la decisione (§3):
//
//   - decisione.go: Richiesta, Decisione ed Esito, cioè cosa si guarda di
//     un nodo prima che parta e cosa si registra nel run;
//   - regole.go: Regola, Insieme e Decidi, con le sole regole ricavate da
//     PLUGIN_SECRET_TEAMS (DaAmbiente), che danno gli stessi esiti di
//     segreti.AmmessoAlTeam. Senza regole sui bersagli si consente tutto,
//     in modalità di compatibilità.
//
// Dal passo 5 le regole guardano anche gli effetti del plugin e l'origine
// del lancio, e possono toccare i workflow comuni (AncheComuni). Quelle
// scritte dalla console stanno nel DB e le tiene services/policystore, che
// le unisce a quelle delle variabili (Fonte, Unisci, RegoleDa).
//
// Dal passo 6 contiene anche il controllo dei bersagli sugli ambiti
// autorizzati (ambiti.go): regole EsitoConsenti con Bersagli e una modalità
// per team (off, registra, applica), che lo store passa all'Insieme
// (ConModalita), anche per i workflow comuni lanciati da chi lavora per
// team; e la lettura dei valori dei campi bersaglio (bersaglio.go,
// BersaglioDi), l'unica che usano la policy e il perimetro dell'agente: un
// valore che non si riduce in modo univoco a un host è ambiguo, mai
// scartato. Dal passo 6b una decisione che consente con il controllo acceso
// porta gli ambiti per netguard (Decisione.Netguard), che li applica alle
// connessioni del plugin; RegolaFuoriDaNetguard nega in applica chi fa rete
// fuori da netguard senza un controllo pulito, o non riceve gli ambiti.
//
// Dal passo 7 le regole "nega" possono valere solo in certe ore
// (finestre.go): Regola.Finestre, valutate a Richiesta.Quando con il fuso
// di ogni finestra, e Regola.FuoriFinestre per il contrario. Sempre dal
// passo 7 una regola può avere EsitoApprovazione: Decidi la riporta dopo le
// "nega" e dopo un controllo dei bersagli che nega, prima di ogni consenso;
// chi decide (services/flow) apre la richiesta e sospende il nodo.
//
// Dal passo 4 la richiesta di un nodo o di uno strumento dell'agente la
// costruisce il sottopackage nodo, che importano sia services/flow sia
// services/agent e che può dipendere da plugincontract e runctx.
//
// Il package dipende solo dalla libreria standard: lo importano anche i
// plugin, attraverso plugins/segreti.
package policy
