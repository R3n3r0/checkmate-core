// aggiorna rigenera la tabella embedded di eol da endoflife.date (API v1,
// dati con licenza MIT). Si lancia dalla directory della libreria:
//
//	cd plugins/eol && go generate
//
// I prodotti sono quelli che i plugin cercano: sistemi operativi (os-eol di
// smb-audit, ad-ldap-audit, ssh e winrm-inventory, image-trust), server e
// runtime web (eol-software di web-fingerprint), database e piattaforme. Se
// un prodotto non risponde la tabella NON viene riscritta.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"go-va-continous-scanner/plugins/eol"
)

var prodotti = []string{
	// Sistemi operativi e distribuzioni (anche immagini base).
	"windows", "windows-server", "windows-embedded", "macos", "ubuntu", "debian", "rhel", "centos", "centos-stream",
	"almalinux", "rocky-linux", "oracle-linux", "alpine-linux", "amazon-linux", "sles", "opensuse", "fedora",
	"freebsd", "openbsd", "esxi", "vcenter", "photon", "proxmox-ve", "truenas", "fortios", "panos", "cisco-ios-xe",
	"routeros", "big-ip", "linux",
	// Server web, proxy e application server.
	"nginx", "apache-http-server", "tomcat", "eclipse-jetty", "haproxy", "varnish", "caddy", "traefik", "envoy",
	"squid", "redhat-jboss-eap",
	// Runtime e linguaggi.
	"php", "python", "nodejs", "go", "ruby", "perl", "dotnet", "dotnetfx", "eclipse-temurin", "oracle-jdk",
	"amazon-corretto", "openssl",
	// Framework e CMS.
	"wordpress", "drupal", "joomla", "magento", "typo3", "mediawiki", "moodle", "nextcloud", "django", "laravel",
	"rails", "spring-framework", "spring-boot", "symfony", "angular", "angularjs", "react", "vue", "jquery",
	"bootstrap", "apache-struts", "log4j",
	// Database e code.
	"mysql", "mariadb", "postgresql", "mssqlserver", "oracle-database", "mongodb", "redis", "valkey",
	"elasticsearch", "opensearch", "kibana", "rabbitmq", "apache-kafka", "memcached", "couchbase-server",
	// Piattaforme e strumenti esposti.
	"kubernetes", "docker-engine", "containerd", "jenkins", "gitlab", "grafana", "sonarqube-server", "keycloak",
	"hashicorp-vault", "confluence", "jira-software", "msexchange", "sharepoint", "zabbix", "splunk", "samba",
	"openvpn", "postfix", "exim", "dovecot", "bind-9", "proftpd", "roundcube", "phpmyadmin",
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	alias, err := eol.AliasDallaFonte(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "elenco dei prodotti: %v\n", err)
		os.Exit(1)
	}
	var schede []*eol.Prodotto
	for _, s := range prodotti {
		p, err := eol.Scarica(ctx, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", s, err)
			os.Exit(1)
		}
		schede = append(schede, p)
		time.Sleep(200 * time.Millisecond) // gentilezza verso un servizio gratuito
	}
	gz, err := eol.ScriviSnapshot(schede, alias, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile("snapshot.json.gz", gz, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d prodotti, %d alias, snapshot.json.gz: %d KiB\n", len(schede), len(alias), len(gz)>>10)
}
