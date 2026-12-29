#!/bin/sh
# Entrypoint dell'immagine di checkmate (docs/DOCKER.md).
#
# Prima di avviare il server:
#
#   1. legge i segreti passati come file (API_TOKEN_FILE, DB_PASSWORD_FILE,
#      ... e i secret di docker in /run/secrets);
#   2. prepara la chiave di cifratura delle impostazioni (CHECKMATE_SECRET_KEY
#      o il file nel volume dei dati);
#   3. rifiuta token vuoti o d'esempio, salvo CHECKMATE_DEMO=1;
#   4. prepara il cgroup v2 delegato per i plugin (PLUGIN_CGROUP_PARENT);
#   5. aggiorna la configurazione DNS dentro i rootfs dei plugin.
#
# I sottocomandi backup e restore saltano i passi 3-5: non avviano plugin né
# l'API. Un comando che non è di checkmate (sh, bash) viene eseguito così com'è.
set -eu

log() { echo "entrypoint: $*" >&2; }
fallisci() { echo "entrypoint: ERRORE: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Comando.
if [ $# -eq 0 ]; then
    set -- checkmate
fi
case "$1" in
    checkmate|/usr/local/bin/checkmate) shift; set -- /usr/local/bin/checkmate "$@" ;;
    backup|restore) set -- /usr/local/bin/checkmate "$@" ;;
    *) exec "$@" ;;
esac
sottocomando=${2:-}

# ---------------------------------------------------------------------------
# 1. Segreti da file. Per ogni VAR che ammette un segreto, VAR_FILE (o il
# secret di docker /run/secrets/<var minuscola>) ne contiene il valore. Una
# variabile già impostata vince sul file, ma averle entrambe è un errore di
# configurazione: quale delle due è quella giusta?
for var in API_TOKEN ADMIN_TOKEN METRICS_TOKEN DB_PASSWORD OIDC_CLIENT_SECRET \
           MINIO_SECRET_KEY ANTHROPIC_API_KEY OPENAI_API_KEY; do
    eval "valore=\${$var:-}"
    eval "file=\${${var}_FILE:-}"
    secret="/run/secrets/$(echo "$var" | tr 'A-Z' 'a-z')"
    if [ -z "$file" ] && [ -r "$secret" ]; then
        file="$secret"
    fi
    [ -n "$file" ] || continue
    if [ -n "$valore" ]; then
        fallisci "$var e ${var}_FILE (o $secret) sono impostati entrambi: tienine uno"
    fi
    [ -r "$file" ] || fallisci "${var}_FILE=$file non è leggibile"
    # Una riga sola, senza spazi ai lati: i file creati con echo hanno l'a capo.
    valore=$(tr -d '\r\n' < "$file")
    export "$var=$valore"
    unset "${var}_FILE" || true
done

# ---------------------------------------------------------------------------
# 2. Chiave di cifratura. Con CHECKMATE_SECRET_KEY nell'ambiente, o dal secret
# di docker /run/secrets/checkmate_secret_key, si usa quella; altrimenti il
# file CHECKMATE_SECRET_KEY_FILE nel volume dei dati, generato qui al primo
# avvio (0600) e mai sovrascritto. CHECKMATE_SECRET_KEY_FILE è del server (il
# percorso della chiave generata), per questo non segue la regola dei _FILE.
if [ -z "${CHECKMATE_SECRET_KEY:-}" ] && [ -r /run/secrets/checkmate_secret_key ]; then
    CHECKMATE_SECRET_KEY=$(tr -d '\r\n' < /run/secrets/checkmate_secret_key)
    export CHECKMATE_SECRET_KEY
fi
# Il server la genererebbe da sé al primo segreto salvato; generarla subito
# la mette nel volume prima del primo backup, che senza non si potrebbe
# ripristinare con i segreti leggibili.
if [ -z "${CHECKMATE_SECRET_KEY:-}" ]; then
    chiave="${CHECKMATE_SECRET_KEY_FILE:-/data/secret.key}"
    export CHECKMATE_SECRET_KEY_FILE="$chiave"
    if [ ! -e "$chiave" ]; then
        mkdir -p "$(dirname "$chiave")"
        ( umask 077; head -c 32 /dev/urandom | base64 > "$chiave.tmp" && mv "$chiave.tmp" "$chiave" )
        log "chiave di cifratura generata in $chiave: conservala insieme ai backup"
    fi
fi

# Porta di default del database: la stringa di connessione la vuole sempre.
case "${DB_TYPE:-}" in
    POSTGRES) export DB_PORT="${DB_PORT:-5432}" ;;
    MYSQL)    export DB_PORT="${DB_PORT:-3306}" ;;
esac

# Con Postgres o MySQL la DB_PASSWORD deve esserci ed essere robusta: i plugin
# girano nella stessa rete di compose e raggiungono direttamente il database,
# quindi una password vuota o banale aggira l'intero strato API/Guard (e una
# vuota manda l'immagine Postgres in crash-loop). SQLite non ha password. Il
# controllo vale anche per backup/restore, che si collegano al database.
case "${DB_TYPE:-}" in
    POSTGRES|MYSQL)
        if [ -z "${DB_PASSWORD:-}" ]; then
            fallisci "DB_TYPE=$DB_TYPE richiede DB_PASSWORD (anche via DB_PASSWORD_FILE o secret docker): generala con openssl rand -hex 24"
        fi
        case "$(echo "$DB_PASSWORD" | tr 'A-Z' 'a-z')" in
            password|postgres|mysql|root|admin|checkmate|secret|db|dbpassword|123456|changeme|change-me|cambiami|example|esempio|test)
                fallisci "DB_PASSWORD è un valore banale: scegline una robusta (openssl rand -hex 24)" ;;
        esac
        ;;
esac

case "$sottocomando" in
    backup|restore) exec "$@" ;;
esac

# ---------------------------------------------------------------------------
# 3. Token. BIND_ADDR=0.0.0.0 (il default dell'immagine) espone l'API: il
# server pretende già API_TOKEN o l'SSO, qui si rifiutano anche i valori
# d'esempio e quelli troppo corti per essere casuali.
#
# CHECKMATE_DEMO=1 genera i token mancanti e li salva nel volume, per provare
# l'immagine senza configurare nulla. Non è una configurazione da produzione.
DEMO=${CHECKMATE_DEMO:-0}
genera_token() { head -c 32 /dev/urandom | base64 | tr -d '=+/\n'; }

if [ "$DEMO" = "1" ]; then
    demo_file=/data/demo-tokens.env
    # I token di un avvio precedente si rileggono come valori, non eseguendo
    # il file; quelli impostati nell'ambiente vincono.
    if [ -r "$demo_file" ]; then
        [ -n "${API_TOKEN:-}" ] || API_TOKEN=$(sed -n 's/^API_TOKEN=//p' "$demo_file")
        [ -n "${ADMIN_TOKEN:-}" ] || ADMIN_TOKEN=$(sed -n 's/^ADMIN_TOKEN=//p' "$demo_file")
    fi
    [ -n "${API_TOKEN:-}" ] || API_TOKEN=$(genera_token)
    [ -n "${ADMIN_TOKEN:-}" ] || ADMIN_TOKEN=$(genera_token)
    export API_TOKEN ADMIN_TOKEN
    if [ ! -e "$demo_file" ]; then
        ( umask 077; printf 'API_TOKEN=%s\nADMIN_TOKEN=%s\n' "$API_TOKEN" "$ADMIN_TOKEN" > "$demo_file" )
    fi
    log "MODALITÀ DEMO: token in $demo_file (docker compose exec checkmate cat $demo_file)"
    export ALLOWED_HOSTS="${ALLOWED_HOSTS:-localhost,127.0.0.1}"
fi

# token_debole <valore>: vuoto se va bene, altrimenti il motivo.
token_debole() {
    v="$1"
    case "$(echo "$v" | tr 'A-Z' 'a-z')" in
        *cambiami*|*changeme*|*change-me*|*example*|*esempio*|*placeholder*|*xxxx*|token|secret|password|admin|demo|test)
            echo "è un valore d'esempio"; return ;;
    esac
    if [ "${#v}" -lt 24 ]; then
        echo "è troppo corto (${#v} caratteri, ne servono almeno 24: openssl rand -hex 32)"
    fi
}

if [ "$DEMO" != "1" ]; then
    if [ -z "${API_TOKEN:-}" ] && [ -z "${OIDC_ISSUER:-}" ]; then
        fallisci "API_TOKEN vuoto e SSO non configurato (OIDC_ISSUER): l'API sarebbe aperta. Imposta API_TOKEN (vedi .env.example) o CHECKMATE_DEMO=1 per una prova"
    fi
    for var in API_TOKEN ADMIN_TOKEN METRICS_TOKEN; do
        eval "valore=\${$var:-}"
        [ -n "$valore" ] || continue
        debole=$(token_debole "$valore")
        [ -z "$debole" ] || fallisci "$var $debole"
    done
    if [ -z "${ADMIN_TOKEN:-}" ] && [ -z "${OIDC_ISSUER:-}" ]; then
        log "ATTENZIONE: senza ADMIN_TOKEN, API_TOKEN può installare plugin e scaricare il backup"
    fi
fi

# L'healthcheck interroga /health su localhost: il controllo dell'header Host
# lo deve ammettere. Aggiungere localhost non apre al DNS rebinding, che
# arriva con il nome di un dominio esterno.
if [ -n "${ALLOWED_HOSTS:-}" ]; then
    case ",$(echo "$ALLOWED_HOSTS" | tr -d ' ')," in
        *,\*,*|*,localhost,*) ;;
        *) export ALLOWED_HOSTS="$ALLOWED_HOSTS,localhost" ;;
    esac
else
    fallisci "ALLOWED_HOSTS vuoto: indica i nomi con cui si raggiunge il server (es. checkmate.example.com,localhost)"
fi

# Privilegi del sandbox. Ogni plugin dell'immagine ha un rootfs: senza le
# capability per chroot, namespace e cambio di utente nessuno si avvia, e il
# server partirebbe con decine di errori di caricamento invece che con questo.
cap_eff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)
mancanti=""
for c in 6:SETGID 7:SETUID 5:KILL 18:SYS_CHROOT 21:SYS_ADMIN; do
    bit=${c%%:*}
    if [ $(( (0x$cap_eff >> bit) & 1 )) -eq 0 ]; then
        mancanti="$mancanti ${c#*:}"
    fi
done
if [ -n "$mancanti" ]; then
    fallisci "mancano le capability del sandbox dei plugin:$mancanti. Avvia con docker compose (docker-compose.yml) o con --cap-add per ciascuna, --security-opt apparmor=unconfined e --cgroupns=private: vedi docs/DOCKER.md"
fi

# Network namespace per esecuzione (PLUGIN_NETNS, docs/DESIGN-SANDBOX-RETE.md).
# DEFAULT OFF. Con il flag acceso serve CAP_NET_ADMIN all'HOST (bit 12) per
# portare su lo nel netns del plugin. Se manca: con PLUGIN_NETNS=required si
# fallisce (fail-closed), altrimenti si DECLASSA a off con un avviso e le
# esecuzioni ripartono nel comportamento attuale (come per il cgroup). Si
# normalizza anche il valore, così il server (NetnsGlobaleAttivo) legge "on".
case "$(echo "${PLUGIN_NETNS:-}" | tr 'A-Z' 'a-z' | tr -d ' ')" in
    1|true|on|yes|required)
        if [ $(( (0x$cap_eff >> 12) & 1 )) -eq 1 ]; then
            export PLUGIN_NETNS=on
            log "network namespace per i plugin: attivo (PLUGIN_NETNS=on)"
        elif [ "$(echo "$PLUGIN_NETNS" | tr 'A-Z' 'a-z' | tr -d ' ')" = "required" ]; then
            fallisci "PLUGIN_NETNS=required ma manca CAP_NET_ADMIN: aggiungi NET_ADMIN a cap_add (docker-compose.yml) o non chiederlo come obbligatorio"
        else
            export PLUGIN_NETNS=off
            log "ATTENZIONE: PLUGIN_NETNS richiesto ma manca CAP_NET_ADMIN: declassato a off (aggiungi NET_ADMIN a cap_add per abilitarlo, docs/DOCKER.md)"
        fi
        ;;
esac

# ---------------------------------------------------------------------------
# 4. Cgroup v2 per i plugin: il limite di processi e thread (PLUGIN_MAX_PIDS)
# vale solo con PLUGIN_CGROUP_PARENT. In cgroup v2 un nodo con processi non
# delega controller ai figli: il server si sposta in <cgroup>/host, i plugin
# nascono in <cgroup>/plugins.
#
# CHECKMATE_CGROUP: auto (default: prova, e senza cgroup avvisa e prosegue),
# required (senza cgroup non parte), off (non ci prova).
CGROUP_MODE=${CHECKMATE_CGROUP:-auto}
motivo=""
# prepara_cgroup esporta PLUGIN_CGROUP_PARENT o, se non si può, mette in
# motivo il perché e ritorna 1.
prepara_cgroup() {
    radice=/sys/fs/cgroup
    if [ "$(stat -fc %T "$radice" 2>/dev/null)" != "cgroup2fs" ]; then
        motivo="$radice non è un cgroup v2"; return 1
    fi
    # Con --cgroupns=private (il default di docker su cgroup v2) il cgroup del
    # container è la radice; con cgroupns=host è il percorso in /proc/self/cgroup.
    rel=$(sed -n 's/^0:://p' /proc/self/cgroup)
    dir="$radice${rel%/}"
    if [ ! -w "$dir/cgroup.procs" ]; then
        # Docker monta /sys/fs/cgroup in sola lettura: con CAP_SYS_ADMIN lo si
        # rimonta scrivibile, solo dentro il mount namespace del container.
        mount -o remount,rw "$radice" 2>/dev/null || true
    fi
    if [ ! -w "$dir/cgroup.procs" ]; then
        motivo="$dir non è scrivibile (servono CAP_SYS_ADMIN e cgroupns privato: vedi docs/DOCKER.md)"; return 1
    fi
    if ! grep -qw pids "$dir/cgroup.controllers"; then
        motivo="il controller pids non è disponibile in $dir"; return 1
    fi
    if ! mkdir -p "$dir/host" "$dir/plugins"; then
        motivo="non riesco a creare i cgroup in $dir"; return 1
    fi
    # Tutti i processi del nodo (questo script, ed eventuali altri) in host/.
    # Un processo può terminare nel frattempo: l'errore di quel singolo si ignora.
    for _ in 1 2 3; do
        while read -r pid; do
            echo "$pid" > "$dir/host/cgroup.procs" 2>/dev/null || true
        done < "$dir/cgroup.procs"
        [ -z "$(cat "$dir/cgroup.procs")" ] && break
    done
    if [ -n "$(cat "$dir/cgroup.procs")" ]; then
        motivo="processi rimasti nel cgroup $dir: non posso delegare i controller"; return 1
    fi
    if ! grep -qw pids "$dir/cgroup.subtree_control"; then
        if ! echo +pids > "$dir/cgroup.subtree_control" 2>/dev/null; then
            motivo="non riesco ad abilitare pids in $dir"; return 1
        fi
    fi
    export PLUGIN_CGROUP_PARENT="$dir/plugins"
}

if [ -z "${PLUGIN_CGROUP_PARENT:-}" ] && [ "$CGROUP_MODE" != "off" ]; then
    if ! prepara_cgroup; then
        [ "$CGROUP_MODE" = "required" ] && fallisci "cgroup per i plugin: $motivo"
        log "ATTENZIONE: cgroup per i plugin non disponibile ($motivo): nessun limite a processi e thread dei plugin (CHECKMATE_CGROUP=off per non provarci)"
    fi
fi
if [ -n "${PLUGIN_CGROUP_PARENT:-}" ]; then
    log "cgroup dei plugin: $PLUGIN_CGROUP_PARENT"
fi

# ---------------------------------------------------------------------------
# 5. DNS nei rootfs. Lo script dei rootfs copia resolv.conf e hosts al
# momento della build, ma quelli validi sono del container che gira (con
# docker compose il resolver è 127.0.0.11, e i plugin condividono la rete del
# container). Si aggiornano a ogni avvio.
#
# Con PLUGIN_NETNS=on (network namespace per esecuzione, docs/DESIGN-SANDBOX-RETE.md)
# il plugin NON condivide la rete del container: 127.0.0.11 non è raggiungibile
# dal suo netns. L'host fa ascoltare un forwarder DNS su 127.0.0.1:53 DENTRO il
# netns (netns_linux.go), che inoltra al resolver del container dal netns
# dell'host e, in modalità ambito, filtra per ambito. Quindi il resolv.conf dei
# rootfs deve puntare a 127.0.0.1. Sulla finestra di fallback (preparazione del
# netns fallita, netns condiviso) 127.0.0.1 non risolve: è uno stato degradato
# che si segnala nei log; gli scanner con bersagli per IP restano comunque utili.
if [ -d "${PLUGIN_DEPS_DIR:-}" ]; then
    for etc in "$PLUGIN_DEPS_DIR"/*/etc; do
        [ -d "$etc" ] || continue
        rm -f "$etc/resolv.conf" "$etc/hosts"
        if [ "${PLUGIN_NETNS:-}" = "on" ]; then
            printf 'nameserver 127.0.0.1\n' > "$etc/resolv.conf"
        else
            # rm prima di copiare: un plugin non deve poter far scrivere il
            # server attraverso un link lasciato nel rootfs.
            cp /etc/resolv.conf "$etc/"
        fi
        cp /etc/hosts "$etc/"
    done
fi

mkdir -p "${LOCAL_PATH_STORAGE:-/data/storage}" "${PLUGIN_INSTALL_DIR:-/data/plugins/installed}" \
         "${PLUGIN_KEYS_DIR:-/data/plugins/keys}" "${PLUGIN_CLONE_DIR:-/data/tmp}"

exec "$@"
