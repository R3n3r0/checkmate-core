PLUGIN_BIN := plugins/bin

# GO_BUILD_FLAGS sono i flag comuni di go build (l'immagine Docker usa
# -trimpath). Host e plugin .so vanno compilati con gli stessi: il loader dei
# plugin Go rifiuta un .so costruito con flag diversi da quelli dell'host.
GO_BUILD_FLAGS ?=
# PLUGIN_LDFLAGS valgono solo per i plugin subprocess (l'immagine Docker usa
# "-s -w" per togliere i simboli di debug).
PLUGIN_LDFLAGS ?=
# I plugin subprocess sono statici (CGO_ENABLED=0): partono anche in un rootfs
# base, senza libc. Un binario dinamico lì dentro non trova il loader e il
# caricamento fallisce con "handshake ... EOF" (docs/plugin-dev/05-sandbox.md).
GO_PLUGIN := CGO_ENABLED=0 go build $(GO_BUILD_FLAGS) -ldflags='$(PLUGIN_LDFLAGS)'
# SO_LDFLAGS valgono solo per i .so. Su macOS il loader rifiuta un .so senza
# -no_fixup_chains: il linker recente di Xcode usa le "chained fixups", che
# dlopen dei plugin Go non digerisce ("chained fixups, seg_count does not match
# number of segments"). Serve solo sul .so, non sull'host. Su Linux (anche
# l'immagine Docker) il flag non serve e romperebbe il link, quindi resta vuoto.
SO_LDFLAGS ?=
ifeq ($(shell uname),Darwin)
SO_LDFLAGS := -extldflags=-Wl,-no_fixup_chains
endif
GO_SO := go build $(GO_BUILD_FLAGS) -buildmode=plugin -ldflags='$(SO_LDFLAGS)'

# Immagine Docker (docs/DOCKER.md).
DOCKER_IMAGE ?= checkmate:dev

.PHONY: build plugins rootfs run test clean ui ui-test docker-build docker-up docker-smoke docker-roundtrip security

# Versioni degli strumenti di make security, fissate: un aggiornamento è
# una scelta, non un effetto di @latest.
GOVULNCHECK_VERSION ?= v1.1.4
GOSEC_VERSION ?= v2.22.4
FUZZTIME ?= 30s

## build: compila l'host, i plugin e la CLI di firma
build: plugins plugin-sign
	go build $(GO_BUILD_FLAGS) -o bin/scanner .

## plugin-sign: compila l'utility di firma dei plugin
plugin-sign:
	go build -o bin/plugin-sign ./cmd/plugin-sign

## plugins: compila i plugin d'esempio nei due runtime (.so fidato + eseguibile subprocess)
plugins:
	mkdir -p $(PLUGIN_BIN)
	$(GO_SO) -o $(PLUGIN_BIN)/hello_scan.so ./plugins/hello_scan
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/hello_scan ./plugins/hello_scan
	$(GO_SO) -o $(PLUGIN_BIN)/port_report.so ./plugins/port_report
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/port_report ./plugins/port_report
	$(GO_SO) -o $(PLUGIN_BIN)/detect.so ./plugins/detect
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/detect ./plugins/detect
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/import_inventory ./plugins/import_inventory
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/baseline_diff ./plugins/baseline_diff
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/change-watch ./plugins/changewatch
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/alert ./plugins/alert
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/notify ./plugins/notify
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/package_inventory ./plugins/package_inventory
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/extract ./plugins/extract
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/constant ./plugins/constant
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/filter ./plugins/filter
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/mapfields ./plugins/mapfields
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/merge ./plugins/merge
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/csv ./plugins/csv
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/split ./plugins/split
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/template ./plugins/template
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/cast ./plugins/cast
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/listops ./plugins/listops
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/http ./plugins/httpcall
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/collect ./plugins/collect
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/portscan ./plugins/portscan
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/reach ./plugins/reach
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/expect ./plugins/expect
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/nmap-scan ./plugins/nmapscan
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/nuclei-scan ./plugins/nucleiscan
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/ssh-host-inventory ./plugins/sshhostinventory
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/endpoint-coverage ./plugins/endpointcoverage
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/lan-discovery ./plugins/landiscovery
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/cve-lookup ./plugins/cvelookup
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/osv-lookup ./plugins/osvlookup
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/lockfile-inventory ./plugins/lockfileinventory
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/repo-scan ./plugins/reposcan
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/subdomain-enum ./plugins/subdomains
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/tls-check ./plugins/tlscheck
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/tls-deep ./plugins/tlsdeep
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/http-headers ./plugins/httpheaders
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/dns-mail ./plugins/dnsmail
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/dns-audit ./plugins/dnsaudit
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/http-exposure ./plugins/httpexposure
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/content-discovery ./plugins/contentdiscovery
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/web-misconfig ./plugins/webmisconfig
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/web-crawl ./plugins/webcrawl
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/web-fingerprint ./plugins/webfingerprint
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/web-screenshot ./plugins/webscreenshot
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/browser-crawl ./plugins/browsercrawl
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/js-secrets ./plugins/jssecrets
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/api-surface ./plugins/apisurface
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/zap-baseline ./plugins/zapbaseline
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/subdomain-takeover ./plugins/subtakeover
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/dangling-dns ./plugins/danglingdns
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/edge-shield ./plugins/edgeshield
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/db-exposure ./plugins/dbexposure
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/rdap-domain ./plugins/rdapdomain
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/smtp-check ./plugins/smtpcheck
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/ftp-check ./plugins/ftpcheck
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/banner-grab ./plugins/bannergrab
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/ntp-check ./plugins/ntpcheck
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/kev-check ./plugins/kevcheck
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/epss-score ./plugins/epss
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/vuln-priority-intel ./plugins/vulnpriority
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/dnsbl-check ./plugins/dnsbl
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/asn-lookup ./plugins/asnlookup
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/threat-intel ./plugins/threatintel
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/surface-scope ./plugins/surfacescope
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/internet-search-discovery ./plugins/internetsearch
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/netblock-recon ./plugins/netblockrecon
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/github-issue ./plugins/githubissue
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/remediation-pr ./plugins/remediationpr
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/markdown-report ./plugins/mdreport
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/risk-score ./plugins/riskscore
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/finding-correlate ./plugins/correlate
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/remediation-advisor ./plugins/remediation
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/finding-filter ./plugins/findingfilter
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/fp-likelihood ./plugins/fplikelihood
	$(GO_PLUGIN) -o $(PLUGIN_BIN)/poc-verify ./plugins/pocverify

## rootfs: prepara il rootfs delle dipendenze di un plugin
##         uso: make rootfs NAME=nmap-scan CMDS=nmap
##         senza CMDS prepara un rootfs base, sufficiente per un binario statico
##         NAME deve coincidere col nome del binario in plugins/bin, cosi' il
##         seed di sviluppo lo assegna da se'. DATA aggiunge file o directory
##         di dati per gli strumenti che lo script non conosce.
rootfs:
	@test -n "$(NAME)" || (echo "manca NAME=<nome-rootfs>" >&2; exit 2)
	EXTRA_DATA="$(DATA)" ./scripts/plugin-rootfs.sh $(NAME) $(CMDS)

## run: compila i plugin e avvia l'host
run: plugins
	go run .

## ui: ricompila la console (web/ui) in web/dist, incorporata nel binario.
##     Serve Node solo a chi modifica la console: web/dist è versionata.
ui:
	cd web/ui && npm ci && npm run build

## ui-test: test e lint della console
ui-test:
	cd web/ui && npm test && npm run lint

## test: esegue i test
test:
	go test ./...

## security: i controlli automatici della review di sicurezza
##           (docs/SECURITY-REVIEW.md): vulnerabilità note nelle dipendenze
##           Go e npm, analisi statica, fuzzing dei punti che toccano dati
##           non fidati
security:
	go vet ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-generated -exclude-dir=third_party ./...
	cd web/ui && npm audit --omit=dev
	go test ./services/flow/ -run '^$$' -fuzz FuzzSostituisciParametri -fuzztime $(FUZZTIME)
	go test ./services/flow/ -run '^$$' -fuzz FuzzHostScoperti -fuzztime $(FUZZTIME)

## docker-build: costruisce l'immagine (host, console, tutti i plugin con i
##               loro rootfs, nmap, nuclei con i template, trivy)
docker-build:
	docker build -t $(DOCKER_IMAGE) .

## docker-up: avvia lo stack di docker-compose.yml (SQLite) con l'immagine locale
docker-up:
	CHECKMATE_IMAGE=$(DOCKER_IMAGE) docker compose up -d --build

## docker-smoke: avvia lo stack, verifica plugin e un workflow, poi lo smonta
docker-smoke:
	CHECKMATE_IMAGE=$(DOCKER_IMAGE) ./scripts/docker-smoke.sh

## docker-roundtrip: backup da SQLite, ripristino in Postgres e MySQL, verifica
docker-roundtrip:
	CHECKMATE_IMAGE=$(DOCKER_IMAGE) ./scripts/docker-backup-roundtrip.sh

## clean: rimuove gli artefatti
clean:
	rm -rf bin $(PLUGIN_BIN)
