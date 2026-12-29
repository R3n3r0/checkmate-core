package main

import (
	"context"

	"go-va-continous-scanner/plugincontract"
)

// Servizio e' una sonda con la sua porta di default.
type Servizio struct {
	Nome    string
	Porta   int
	Titolo  string
	Sonda   func(ctx context.Context, host string, porta int) Esito
	Rimedio string
	Riferim []string
	// Gravita e' quella dell'accesso senza autenticazione.
	Gravita plugincontract.Severity
}

// Servizi e' la lista delle sonde, nell'ordine in cui si riportano.
var Servizi = []Servizio{
	{Nome: "redis", Porta: 6379, Titolo: "Redis", Sonda: sondaRedis, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Impostare requirepass o gli ACL, legare Redis a un'interfaccia interna (bind) e lasciare attivo protected-mode. Un Redis aperto permette di leggere tutti i dati e, con CONFIG SET, spesso di eseguire codice sull'host.",
		Riferim: []string{"https://redis.io/docs/latest/operate/oss_and_stack/management/security/"}},
	{Nome: "memcached", Porta: 11211, Titolo: "Memcached", Sonda: sondaMemcached, Gravita: plugincontract.SeverityHigh,
		Rimedio: "Legare memcached a un'interfaccia interna (-l), disattivare UDP (-U 0) e, se serve, attivare SASL. Un memcached aperto espone la cache e si presta ad attacchi di amplificazione.",
		Riferim: []string{"https://github.com/memcached/memcached/wiki/SASLHowto"}},
	{Nome: "elasticsearch", Porta: 9200, Titolo: "Elasticsearch/OpenSearch", Sonda: sondaElasticsearch, Gravita: plugincontract.SeverityHigh,
		Rimedio: "Attivare la sicurezza (xpack.security.enabled o il plugin security di OpenSearch) con autenticazione e TLS, e non esporre la porta 9200 su Internet.",
		Riferim: []string{"https://www.elastic.co/guide/en/elasticsearch/reference/current/secure-cluster.html"}},
	{Nome: "mongodb", Porta: 27017, Titolo: "MongoDB", Sonda: sondaMongo, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Attivare l'autenticazione (security.authorization: enabled), legare mongod a un'interfaccia interna (net.bindIp) e filtrare la porta 27017.",
		Riferim: []string{"https://www.mongodb.com/docs/manual/administration/security-checklist/"}},
	{Nome: "couchdb", Porta: 5984, Titolo: "CouchDB", Sonda: sondaCouch, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Creare un amministratore (niente \"admin party\"), attivare require_valid_user e non esporre la porta 5984.",
		Riferim: []string{"https://docs.couchdb.org/en/stable/intro/security.html"}},
	{Nome: "etcd", Porta: 2379, Titolo: "etcd", Sonda: sondaEtcd, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Attivare l'autenticazione di etcd e i certificati client (--client-cert-auth), e raggiungere etcd solo dai nodi del control plane. In un cluster Kubernetes etcd contiene tutti i Secret.",
		Riferim: []string{"https://etcd.io/docs/latest/op-guide/security/"}},
	{Nome: "docker", Porta: 2375, Titolo: "API di Docker", Sonda: sondaDocker, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Non esporre il demone Docker su TCP in chiaro. Se serve l'accesso remoto, usare la porta 2376 con TLS e certificati client, o SSH. L'API di Docker aperta equivale a root sull'host.",
		Riferim: []string{"https://docs.docker.com/engine/security/protect-access/"}},
	{Nome: "kubelet", Porta: 10250, Titolo: "kubelet", Sonda: sondaKubelet, Gravita: plugincontract.SeverityCritical,
		Rimedio: "Disattivare l'accesso anonimo al kubelet (--anonymous-auth=false) e usare --authorization-mode=Webhook. Un kubelet aperto permette di eseguire comandi nei container.",
		Riferim: []string{"https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/"}},
}

var indiceServizi = func() map[string]int {
	m := map[string]int{}
	for i, s := range Servizi {
		m[s.Nome] = i
	}
	return m
}()

func nomiServizi() []string {
	out := make([]string, len(Servizi))
	for i, s := range Servizi {
		out[i] = s.Nome
	}
	return out
}
