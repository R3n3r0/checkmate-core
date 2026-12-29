# syntax=docker/dockerfile:1.7
#
# Immagine di checkmate: host, console, tutti i plugin subprocess ciascuno nel
# proprio rootfs, e gli strumenti esterni dei plugin che ne hanno bisogno
# (nmap per nmap-scan, nuclei con i template per nuclei-scan, trivy per
# container-scan, iac-scan e sbom-generate, cosign per image-trust,
# Betterleaks e opengrep facoltativo per repo-scan, OWASP ZAP per
# zap-baseline e, solo su richiesta, chrome-headless-shell per web-screenshot
# e browser-crawl). Guida completa: docs/DOCKER.md.
#
#   docker build -t checkmate .
#   docker build -t checkmate --build-arg TRIVY_DB=1 .   # database di trivy incluso (offline)
#   docker build -t checkmate --build-arg OPENGREP=1 .   # SAST di repo-scan con opengrep
#   docker build -t checkmate --build-arg WEB_SCREENSHOT=1 .   # Chromium per web-screenshot (~300 MB)
#   docker build -t checkmate --build-arg BROWSER_CRAWL=1 .   # Chromium per browser-crawl (~300 MB, stesso di WEB_SCREENSHOT)
#
# Le versioni sono tutte fissate qui: aggiornarne una è una modifica di questo
# file, con il checksum ufficiale della nuova release.

# Go come in go.mod (go 1.26), Node come nella CI della console (22).
ARG GO_VERSION=1.26.11
ARG NODE_VERSION=22.23.2
ARG DEBIAN_VERSION=trixie-20261123-slim
# Strumenti dei plugin. Globali perché servono anche alle etichette
# dell'immagine finale.
# nuclei: https://github.com/projectdiscovery/nuclei/releases (nuclei_<v>_checksums.txt)
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
# Template di nuclei: la release di projectdiscovery/nuclei-templates. Il
# checksum è facoltativo (GitHub non pubblica un file di checksum per
# l'archivio del tag): se indicato, l'archivio deve corrispondere.
ARG NUCLEI_TEMPLATES_VERSION=10.5.2
ARG NUCLEI_TEMPLATES_SHA256=
# trivy: https://github.com/aquasecurity/trivy/releases (trivy_<v>_checksums.txt)
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
# cosign verifica la firma di trivy (bundle sigstore della release, firmato
# dal workflow di rilascio di aquasecurity/trivy con l'identità OIDC di GitHub
# Actions), oltre al checksum: un checksum dice che il file è quello indicato
# qui, la firma che l'ha pubblicato aquasecurity. Lo stesso binario, con il
# suo checksum, va nel rootfs di image-trust, che verifica le firme delle
# immagini analizzate.
# cosign: https://github.com/sigstore/cosign/releases (cosign_checksums.txt)
ARG COSIGN_VERSION=3.1.4
ARG COSIGN_SHA256_AMD64=424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa
ARG COSIGN_SHA256_ARM64=ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2
# Betterleaks (MIT), segreti nei repository per repo-scan:
# https://github.com/betterleaks/betterleaks/releases (checksums.txt)
ARG BETTERLEAKS_VERSION=1.10.1
ARG BETTERLEAKS_SHA256_AMD64=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e
ARG BETTERLEAKS_SHA256_ARM64=62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf
# opengrep (LGPL-2.1), SAST facoltativo di repo-scan: OPENGREP=1 lo mette
# nel rootfs del plugin (circa +45 MB). Il binario manylinux della release,
# con lo sha256 pubblicato da GitHub per l'asset:
# https://github.com/opengrep/opengrep/releases. Le regole non sono incluse
# (repo-scan porta le sue; quelle del Semgrep Registry non si possono
# distribuire): un pack con licenza adatta si monta nel rootfs.
ARG OPENGREP=0
ARG OPENGREP_VERSION=1.33.1
ARG OPENGREP_SHA256_AMD64=46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808
ARG OPENGREP_SHA256_ARM64=d1433f63a90b8bc0b6ad4b498a13b372b856ce9a754a43484ba4920fe2d76dcf
# ZAP per zap-baseline, con una JRE sua, solo nel rootfs del plugin (circa
# 400 MB). ZAP=0 costruisce l'immagine senza: il binario di zap-baseline
# viene tolto, e il plugin non c'è. Il checksum di ZAP è quello di
# ZapVersions.xml (https://github.com/zaproxy/zap-admin), voce <linux>; la JRE
# è Eclipse Temurin 21 (checksum da https://api.adoptium.net/v3/assets/).
ARG ZAP=1
ARG ZAP_VERSION=2.17.0
ARG ZAP_SHA256=efe799aaa3627db683b43f00c9c210aea0b75c00cc8f0a0f0434d12bb3ddde5a
ARG TEMURIN_RELEASE=jdk-21.0.13.1+2
ARG TEMURIN_FILE_VERSION=21.0.13.1_2
ARG TEMURIN_SHA256_AMD64=18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0
ARG TEMURIN_SHA256_ARM64=52bc58323d9266538a6361a3cf8365fc1186dd9510d7f33f623681c4aabb7e72
# chrome-headless-shell di Chrome for Testing (build di Chromium) per
# web-screenshot e browser-crawl, nel solo rootfs di quei plugin e solo con
# WEB_SCREENSHOT=1 o BROWSER_CRAWL=1: circa 300 MB con librerie e font, che la
# maggior parte delle installazioni non vuole. Senza, il binario del plugin
# esce dall'immagine (il plugin non si caricherebbe). Lo sha256 e' quello degli
# zip della release (Google non pubblica un file di checksum).
# https://googlechromelabs.github.io/chrome-for-testing/
ARG WEB_SCREENSHOT=0
# browser-crawl usa lo stesso chrome-headless-shell di web-screenshot: basta
# uno dei due flag perche' Chromium entri nell'immagine.
ARG BROWSER_CRAWL=0
ARG CHROME_HEADLESS_VERSION=158.0.8127.88
ARG CHROME_HEADLESS_SHA256_AMD64=63401333cc587645bfaeea7f0c90958b327d249251e23954a47f30112ca23d5b
ARG CHROME_HEADLESS_SHA256_ARM64=9f89b7ef6574e4bbf6ddda9f17f1fab5626e93d6f7d852653232d0d3554df975

# ---------------------------------------------------------------------------
# Console: web/ui → web/dist, che il binario incorpora (web/embed.go).
FROM node:${NODE_VERSION}-alpine AS ui
WORKDIR /src/web/ui
COPY web/ui/package.json web/ui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ui/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# Host e plugin. L'host è dinamico (CGO: SQLite), i plugin subprocess statici
# (CGO_ENABLED=0, vedi il Makefile): nel rootfs base non c'è libc.
FROM golang:${GO_VERSION}-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/ third_party/
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=ui /src/web/dist/ web/dist/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    make plugins GO_BUILD_FLAGS=-trimpath PLUGIN_LDFLAGS="-s -w" \
 && go build -trimpath -ldflags="-s -w" -o /out/checkmate . \
 && go build -trimpath -ldflags="-s -w" -o /out/plugin-sign ./cmd/plugin-sign \
 && mkdir -p /out/plugins \
 # I .so girano dentro l'host, senza sandbox: nell'immagine restano solo i
 # plugin subprocess (hello-scan e port-report ci sono anche in quella forma).
 && find plugins/bin -maxdepth 1 -type f -perm -u+x ! -name '*.so' -exec cp {} /out/plugins/ \;

# ---------------------------------------------------------------------------
# Strumenti esterni e rootfs per plugin.
FROM debian:${DEBIAN_VERSION} AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION
ARG NUCLEI_SHA256_AMD64
ARG NUCLEI_SHA256_ARM64
ARG NUCLEI_TEMPLATES_VERSION
ARG NUCLEI_TEMPLATES_SHA256
ARG TRIVY_VERSION
ARG TRIVY_SHA256_AMD64
ARG TRIVY_SHA256_ARM64
ARG COSIGN_VERSION
ARG COSIGN_SHA256_AMD64
ARG COSIGN_SHA256_ARM64
ARG BETTERLEAKS_VERSION
ARG BETTERLEAKS_SHA256_AMD64
ARG BETTERLEAKS_SHA256_ARM64
ARG OPENGREP
ARG OPENGREP_VERSION
ARG OPENGREP_SHA256_AMD64
ARG OPENGREP_SHA256_ARM64
ARG WEB_SCREENSHOT
ARG BROWSER_CRAWL
ARG CHROME_HEADLESS_VERSION
ARG CHROME_HEADLESS_SHA256_AMD64
ARG CHROME_HEADLESS_SHA256_ARM64
# TRIVY_COSIGN=0 salta la verifica della firma (build senza accesso a
# Sigstore, che serve per la radice di fiducia): resta il checksum.
ARG TRIVY_COSIGN=1
# TRIVY_DB=1 scarica nell'immagine il database delle vulnerabilità di trivy
# (circa 1,8 GB), per le analisi senza rete; TRIVY_JAVA_DB=1 anche quello dei
# jar.
ARG TRIVY_DB=0
ARG TRIVY_JAVA_DB=0
ARG ZAP
ARG ZAP_VERSION
ARG ZAP_SHA256
ARG TEMURIN_RELEASE
ARG TEMURIN_FILE_VERSION
ARG TEMURIN_SHA256_AMD64
ARG TEMURIN_SHA256_ARM64

# iproute2 (ip) e nftables (nft) servono SOLO all'host per il network namespace
# per esecuzione (PLUGIN_NETNS=on, docs/DESIGN-SANDBOX-RETE.md): coppia veth,
# NAT e regole nft nel netns del plugin. Non li usa alcun plugin. Senza, con il
# flag acceso la preparazione del netns-ambito ripiega sul comportamento attuale
# (netns condiviso) e lo segnala nei log. nsenter è già in util-linux (base).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip nmap iproute2 nftables \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/dl
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) n_arch=linux_amd64; n_sum="$NUCLEI_SHA256_AMD64"; t_arch=Linux-64bit; t_sum="$TRIVY_SHA256_AMD64"; c_arch=amd64; c_sum="$COSIGN_SHA256_AMD64"; \
             b_arch=linux_x64; b_sum="$BETTERLEAKS_SHA256_AMD64"; o_arch=x86; o_sum="$OPENGREP_SHA256_AMD64" ;; \
      arm64) n_arch=linux_arm64; n_sum="$NUCLEI_SHA256_ARM64"; t_arch=Linux-ARM64; t_sum="$TRIVY_SHA256_ARM64"; c_arch=arm64; c_sum="$COSIGN_SHA256_ARM64"; \
             b_arch=linux_arm64; b_sum="$BETTERLEAKS_SHA256_ARM64"; o_arch=aarch64; o_sum="$OPENGREP_SHA256_ARM64" ;; \
      *) echo "architettura non supportata: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    n_file="nuclei_${NUCLEI_VERSION}_${n_arch}.zip"; \
    curl -fsSLo "$n_file" "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${n_file}"; \
    echo "${n_sum}  ${n_file}" | sha256sum -c -; \
    unzip -q "$n_file" nuclei -d /usr/local/bin; \
    t_file="trivy_${TRIVY_VERSION}_${t_arch}.tar.gz"; \
    curl -fsSLo "$t_file" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${t_file}"; \
    echo "${t_sum}  ${t_file}" | sha256sum -c -; \
    # cosign, con checksum: serve a image-trust (nel suo rootfs, mai
    # nell'immagine finale) e qui sotto a verificare la firma di trivy.
    c_file="cosign-linux-${c_arch}"; \
    curl -fsSLo "$c_file" "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/${c_file}"; \
    echo "${c_sum}  ${c_file}" | sha256sum -c -; \
    install -m 0755 "$c_file" /usr/local/bin/cosign; \
    # Firma di trivy: cosign verifica il bundle sigstore contro l'identità
    # del workflow di rilascio di quel tag.
    if [ "$TRIVY_COSIGN" = "1" ]; then \
      curl -fsSLo "${t_file}.sigstore.json" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${t_file}.sigstore.json"; \
      cosign verify-blob "$t_file" \
        --bundle "${t_file}.sigstore.json" \
        --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v${TRIVY_VERSION}" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com"; \
    fi; \
    tar -xzf "$t_file" -C /usr/local/bin trivy; \
    chmod 0755 /usr/local/bin/nuclei /usr/local/bin/trivy; \
    # Betterleaks per repo-scan: solo il binario, nel rootfs del plugin.
    b_file="betterleaks_${BETTERLEAKS_VERSION}_${b_arch}.tar.gz"; \
    curl -fsSLo "$b_file" "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/${b_file}"; \
    echo "${b_sum}  ${b_file}" | sha256sum -c -; \
    tar -xzf "$b_file" -C /usr/local/bin betterleaks; \
    chmod 0755 /usr/local/bin/betterleaks; \
    # opengrep, facoltativo: SAST di repo-scan.
    if [ "$OPENGREP" = "1" ]; then \
      o_file="opengrep_manylinux_${o_arch}"; \
      curl -fsSLo "$o_file" "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${o_file}"; \
      echo "${o_sum}  ${o_file}" | sha256sum -c -; \
      install -m 0755 "$o_file" /usr/local/bin/opengrep; \
    fi; \
    tpl="nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    curl -fsSLo "$tpl" "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    if [ -n "$NUCLEI_TEMPLATES_SHA256" ]; then echo "${NUCLEI_TEMPLATES_SHA256}  ${tpl}" | sha256sum -c -; fi; \
    mkdir -p /usr/share/nuclei-templates; \
    tar -xzf "$tpl" --strip-components=1 -C /usr/share/nuclei-templates; \
    # Solo i template: documentazione, CI e script del repository non servono.
    rm -rf /usr/share/nuclei-templates/.github; \
    chmod -R a+rX /usr/share/nuclei-templates; \
    rm -rf /tmp/dl; \
    nuclei -version 2>&1 | head -n 2; trivy --version | head -n 1; nmap --version | head -n 1; cosign version 2>&1 | grep -m1 GitVersion; \
    betterleaks version 2>&1 | head -n 1; \
    if [ -x /usr/local/bin/opengrep ]; then opengrep --version 2>&1 | head -n 1; fi

# ZAP e la sua JRE in /opt/zap, lo stesso percorso che avranno nel rootfs di
# zap-baseline: ZAP in /opt/zap (zap.jar e plugin/), Temurin in /opt/zap/jre.
# Gli add-on sono quelli della release, senza aggiornamenti (il plugin avvia
# ZAP con -silent), e senza quelli che attaccano, aprono un browser o fanno
# telemetria: active scan, fuzzer, brute force, OAST, AJAX spider e
# Selenium con i webdriver, client spider, HUD, Zest e le sequenze, invoke
# (lancia programmi esterni). callhome resta: ZAP 2.17 non parte senza, e la
# telemetria la spegne -notel.
RUN set -eu; \
    if [ "$ZAP" != "1" ]; then echo "ZAP=0: zap-baseline escluso dall'immagine"; exit 0; fi; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) j_arch=x64; j_sum="$TEMURIN_SHA256_AMD64" ;; \
      arm64) j_arch=aarch64; j_sum="$TEMURIN_SHA256_ARM64" ;; \
      *) echo "architettura non supportata: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /tmp/zap /opt/zap/jre; cd /tmp/zap; \
    z_file="ZAP_${ZAP_VERSION}_Linux.tar.gz"; \
    curl -fsSLo "$z_file" "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/${z_file}"; \
    echo "${ZAP_SHA256}  ${z_file}" | sha256sum -c -; \
    tar -xzf "$z_file" --strip-components=1 -C /opt/zap; \
    j_file="OpenJDK21U-jre_${j_arch}_linux_hotspot_${TEMURIN_FILE_VERSION}.tar.gz"; \
    j_tag=$(printf '%s' "$TEMURIN_RELEASE" | sed 's/+/%2B/'); \
    curl -fsSLo "$j_file" "https://github.com/adoptium/temurin21-binaries/releases/download/${j_tag}/${j_file}"; \
    echo "${j_sum}  ${j_file}" | sha256sum -c -; \
    tar -xzf "$j_file" --strip-components=1 -C /opt/zap/jre; \
    mv "/opt/zap/zap-${ZAP_VERSION}.jar" /opt/zap/zap.jar; \
    rm -f /opt/zap/zap.sh /opt/zap/zap.bat /opt/zap/zap.ico; \
    for a in ascanrules ascanrulesBeta ascanrulesAlpha bruteforce fuzz oast hud selenium webdriverlinux \
             spiderAjax client domxss quickstart authhelper zest sequence invoke retest graaljs scanpolicies; do \
      rm -f /opt/zap/plugin/"$a"-*.zap; \
    done; \
    chmod -R a+rX /opt/zap; \
    rm -rf /tmp/zap; \
    /opt/zap/jre/bin/java -version 2>&1 | head -n 1; ls /opt/zap/plugin | wc -l

# chrome-headless-shell per web-screenshot e browser-crawl (WEB_SCREENSHOT=1 o
# BROWSER_CRAWL=1), con lo sha256 dello zip fissato sopra, le librerie di
# sistema che chiede (deb.deps del pacchetto, nei nomi di trixie) e i font. Va
# solo nel rootfs di quei plugin, mai nell'immagine finale. Una libreria
# mancante fa fallire qui la build, non il plugin a runtime.
RUN set -eu; \
    if [ "$WEB_SCREENSHOT" != "1" ] && [ "$BROWSER_CRAWL" != "1" ]; then exit 0; fi; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) h_arch=linux64; h_sum="$CHROME_HEADLESS_SHA256_AMD64" ;; \
      arm64) h_arch=linux-arm64; h_sum="$CHROME_HEADLESS_SHA256_ARM64" ;; \
      *) echo "architettura non supportata: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libcups2t64 \
      libdbus-1-3 libexpat1 libgbm1 libglib2.0-0t64 libpango-1.0-0 libcairo2 libudev1 \
      libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
      libasound2t64 fontconfig fonts-liberation fonts-dejavu-core; \
    rm -rf /var/lib/apt/lists/*; \
    d=$(mktemp -d); \
    h_file="chrome-headless-shell-${h_arch}.zip"; \
    curl -fsSLo "$d/$h_file" "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_HEADLESS_VERSION}/${h_arch}/${h_file}"; \
    (cd "$d" && echo "${h_sum}  ${h_file}" | sha256sum -c -); \
    unzip -q "$d/$h_file" -d "$d"; \
    mkdir -p /opt/chrome-headless-shell; \
    cp -a "$d/chrome-headless-shell-${h_arch}/." /opt/chrome-headless-shell/; \
    chmod -R a+rX /opt/chrome-headless-shell; \
    rm -rf "$d"; \
    mancanti=$(ldd /opt/chrome-headless-shell/chrome-headless-shell | grep 'not found' || true); \
    if [ -n "$mancanti" ]; then echo "librerie mancanti per chrome-headless-shell: $mancanti" >&2; exit 1; fi; \
    echo "chrome-headless-shell ${CHROME_HEADLESS_VERSION} (${h_arch})"

COPY scripts/plugin-rootfs.sh /usr/local/bin/plugin-rootfs.sh
COPY --from=build /out/plugins/ /opt/checkmate/plugins/
# Senza ZAP il plugin non entra nell'immagine: senza java nel rootfs non si
# caricherebbe, e lo smoke test lo conterebbe fra i plugin mancanti.
RUN if [ "$ZAP" != "1" ]; then rm -f /opt/checkmate/plugins/zap-baseline; fi

# Un rootfs per plugin, con il nome del binario: il seed (PLUGIN_DIR) lo
# assegna da sé (services/plugins, SeedFromDir). Ognuno ha il suo, non uno
# condiviso: l'host copia il plugin in /plugin.bin del rootfs a ogni avvio, e
# due plugin nello stesso rootfs si scambierebbero il binario. Tutti hanno il
# bundle delle CA, per i plugin che parlano HTTPS; "base" serve ai plugin
# installati via API (campo "rootfs").
ENV PLUGIN_DEPS_DIR=/opt/checkmate/deps
RUN set -eu; \
    ca=/etc/ssl/certs/ca-certificates.crt; \
    for p in /opt/checkmate/plugins/* base; do \
      name=$(basename "$p"); \
      extra=; \
      case "$name" in \
        nmap-scan)      cmds=nmap ;; \
        nuclei-scan)    cmds=nuclei ;; \
        container-scan) cmds=trivy ;; \
        # iac-scan usa lo stesso binario di trivy (sha256 e firma
        # verificati sopra) con i check embedded: niente database, la
        # cache va in una cartella per run nella /tmp del rootfs.
        iac-scan)       cmds=trivy ;; \
        # sbom-generate: trivy senza database delle vulnerabilità (un
        # formato SBOM non le cerca); cache per run, o /var/lib/trivy.
        sbom-generate)  cmds=trivy ;; \
        # image-trust: cosign verifica le firme; la TUF root di sigstore
        # va in una cartella per run nella /tmp del rootfs.
        image-trust)    cmds=cosign ;; \
        # repo-scan: Betterleaks sempre, opengrep se l'immagine lo ha
        # (OPENGREP=1). Nessuno dei due fa rete; il clone lo fa il plugin.
        repo-scan)      cmds=betterleaks; [ -x /usr/local/bin/opengrep ] && cmds="betterleaks opengrep" ;; \
        # web-screenshot: l'albero di chrome-headless-shell copiato com'e'
        # (risorse, locale, SwiftShader accanto al binario), le librerie di
        # ldd, quelle che NSS carica a runtime (softokn, freebl) e i font.
        # Senza WEB_SCREENSHOT=1 il binario del plugin esce dall'immagine:
        # dichiara Requires e non si caricherebbe.
        web-screenshot) \
          if [ "$WEB_SCREENSHOT" != "1" ]; then rm -f "$p"; continue; fi; \
          mkdir -p "$PLUGIN_DEPS_DIR/web-screenshot/opt"; \
          cp -a /opt/chrome-headless-shell "$PLUGIN_DEPS_DIR/web-screenshot/opt/"; \
          extra="/etc/fonts /usr/share/fonts $(dpkg -L libnss3 | grep '\.so' | while read -r f; do [ -f "$f" ] && printf '%s ' "$f"; done)"; \
          if [ -d /var/cache/fontconfig ]; then extra="$extra /var/cache/fontconfig"; fi; \
          cmds=chrome-headless-shell ;; \
        # browser-crawl: stesso chrome-headless-shell di web-screenshot (stesso
        # Requires, stesso percorso /opt/chrome-headless-shell), con le stesse
        # librerie (ldd + le .so che NSS carica a runtime) e i font. Senza
        # BROWSER_CRAWL=1 il binario del plugin esce dall'immagine: dichiara
        # Requires e non si caricherebbe.
        browser-crawl) \
          if [ "$BROWSER_CRAWL" != "1" ]; then rm -f "$p"; continue; fi; \
          mkdir -p "$PLUGIN_DEPS_DIR/browser-crawl/opt"; \
          cp -a /opt/chrome-headless-shell "$PLUGIN_DEPS_DIR/browser-crawl/opt/"; \
          extra="/etc/fonts /usr/share/fonts $(dpkg -L libnss3 | grep '\.so' | while read -r f; do [ -f "$f" ] && printf '%s ' "$f"; done)"; \
          if [ -d /var/cache/fontconfig ]; then extra="$extra /var/cache/fontconfig"; fi; \
          cmds=chrome-headless-shell ;; \
        *)              cmds= ;; \
      esac; \
      # zap-baseline: l'albero di /opt/zap (ZAP e la JRE) e le librerie di
      # sistema di java e delle sue .so; java in /usr/bin con un link
      # relativo, che vale sia nel chroot sia per il controllo di Requires
      # fatto dall'host da fuori.
      if [ "$name" = "zap-baseline" ]; then \
        libs=$(for f in /opt/zap/jre/bin/java $(find /opt/zap/jre/lib -name '*.so'); do ldd "$f" 2>/dev/null || true; done \
               | sed -n 's|.*=> \(/[^ ]*\).*|\1|p; s|^[[:space:]]*\(/[^ ]*\) .*|\1|p' | grep -v '^/opt/zap/' | sort -u); \
        extra="/opt/zap $libs"; \
      fi; \
      EXTRA_DATA="$ca $extra" PATH="/opt/chrome-headless-shell:$PATH" plugin-rootfs.sh "$name" $cmds >/dev/null; \
      if [ "$name" = "zap-baseline" ]; then \
        mkdir -p "$PLUGIN_DEPS_DIR/zap-baseline/usr/bin"; \
        ln -sf ../../opt/zap/jre/bin/java "$PLUGIN_DEPS_DIR/zap-baseline/usr/bin/java"; \
      fi; \
    done; \
    # La cache di trivy (database e layer analizzati) va scritta dal plugin,
    # che gira come nobody (65534).
    install -d -o 65534 -g 65534 -m 0750 "$PLUGIN_DEPS_DIR/container-scan/var/lib/trivy"; \
    install -d -o 65534 -g 65534 -m 0750 "$PLUGIN_DEPS_DIR/sbom-generate/var/lib/trivy"; \
    ls "$PLUGIN_DEPS_DIR" | wc -l

RUN set -eu; \
    cache="$PLUGIN_DEPS_DIR/container-scan/var/lib/trivy"; \
    if [ "$TRIVY_DB" = "1" ]; then trivy image --download-db-only --no-progress --cache-dir "$cache"; fi; \
    if [ "$TRIVY_JAVA_DB" = "1" ]; then trivy image --download-java-db-only --no-progress --cache-dir "$cache"; fi; \
    chown -R 65534:65534 "$cache"

# ---------------------------------------------------------------------------
# Immagine finale: Debian slim, perché l'host è dinamico (glibc) e il
# trampolino del sandbox è l'host stesso. Gli strumenti dei plugin NON sono
# installati qui: stanno solo nei rootfs.
FROM debian:${DEBIAN_VERSION}
ARG NUCLEI_VERSION
ARG NUCLEI_TEMPLATES_VERSION
ARG TRIVY_VERSION
ARG COSIGN_VERSION
ARG BETTERLEAKS_VERSION
ARG OPENGREP
ARG OPENGREP_VERSION
ARG ZAP
ARG ZAP_VERSION
ARG WEB_SCREENSHOT
ARG BROWSER_CRAWL
ARG CHROME_HEADLESS_VERSION
LABEL org.opencontainers.image.title="checkmate" \
      org.opencontainers.image.description="Scanner di vulnerabilità continuo con motore di plugin e workflow" \
      io.checkmate.nuclei.version="${NUCLEI_VERSION}" \
      io.checkmate.nuclei-templates.version="${NUCLEI_TEMPLATES_VERSION}" \
      io.checkmate.trivy.version="${TRIVY_VERSION}" \
      io.checkmate.cosign.version="${COSIGN_VERSION}" \
      io.checkmate.betterleaks.version="${BETTERLEAKS_VERSION}" \
      io.checkmate.opengrep.version="${OPENGREP_VERSION}" \
      io.checkmate.opengrep.included="${OPENGREP}" \
      io.checkmate.zap.enabled="${ZAP}" \
      io.checkmate.zap.version="${ZAP_VERSION}" \
      io.checkmate.web-screenshot="${WEB_SCREENSHOT}" \
      io.checkmate.browser-crawl="${BROWSER_CRAWL}" \
      io.checkmate.chrome-headless-shell.version="${CHROME_HEADLESS_VERSION}"

# ca-certificates: TLS verso DB, OIDC, S3. mount e coreutils sono già nella
# base: servono all'entrypoint (cgroup, chiave).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/checkmate /out/plugin-sign /usr/local/bin/
COPY --from=tools /opt/checkmate/ /opt/checkmate/
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY docker/healthcheck.sh /usr/local/bin/docker-healthcheck.sh

# /data è il volume: database SQLite, secret.key, storage dei file, plugin
# installati via API, chiavi fidate. Memoria, CPU e dimensione dei file dei
# plugin sono più larghe dei default dell'host: con 512 MiB nuclei non parte,
# con 1 GiB di file trivy non scrive il suo database, e 60 s di CPU non bastano
# a una scansione lunga (docs/plugin-dev/05-sandbox.md).
ENV BIND_ADDR=0.0.0.0 \
    PORT=8080 \
    DB_TYPE=SQLITE \
    DB_NAME=/data/checkmate.db \
    CHECKMATE_SECRET_KEY_FILE=/data/secret.key \
    FILE_STORAGE_TYPE=LOCAL \
    LOCAL_PATH_STORAGE=/data/storage \
    PLUGIN_DIR=/opt/checkmate/plugins \
    PLUGIN_DEPS_DIR=/opt/checkmate/deps \
    PLUGIN_INSTALL_DIR=/data/plugins/installed \
    PLUGIN_KEYS_DIR=/data/plugins/keys \
    PLUGIN_CLONE_DIR=/data/tmp \
    PLUGIN_MEMORY_MB=2048 \
    PLUGIN_CPU_SECONDS=600 \
    PLUGIN_FILE_SIZE_MB=4096 \
    TRIVY_CACHE_DIR=/var/lib/trivy \
    PLUGIN_ENV_ALLOW=TRIVY_CACHE_DIR
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

# Root nel container è necessario: chroot e namespace dei plugin richiedono
# CAP_SYS_ADMIN e CAP_SYS_CHROOT nel namespace utente iniziale. I plugin
# girano come nobody (65534). I privilegi minimi sono in docker-compose.yml e
# spiegati in docs/DOCKER.md.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 CMD ["/usr/local/bin/docker-healthcheck.sh"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["checkmate"]
