#!/bin/sh
# Round trip di backup e ripristino fra i dialetti, con l'immagine Docker
# (docs/OPERATIONS.md, "Backup e ripristino").
#
#   scripts/docker-backup-roundtrip.sh                 # immagine checkmate:dev
#   CHECKMATE_IMAGE=checkmate:1.2 scripts/docker-backup-roundtrip.sh
#
# 1. avvia checkmate su SQLite, con Postgres, MySQL e il bersaglio di prova
#    (profili postgres, mysql e test di docker-compose.yml);
# 2. popola il database: un workflow eseguito (run, node_run, finding), un
#    host, un asset, la politica SLA, e un nodo con un output oltre i 64 KiB
#    (il TEXT di MySQL non lo conteneva);
# 3. fa il backup da SQLite, lo ripristina nei database vuoti di Postgres e
#    MySQL, rifà il backup da ciascuno e confronta i conti per tabella;
# 4. avvia il server su Postgres e su MySQL ripristinati e verifica che i
#    plugin si ricarichino e che un nuovo run si salvi (sequenze riallineate).
#
# Alla fine smonta tutto, volumi compresi. Servono docker (compose v2), curl e jq.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${CHECKMATE_IMAGE:-checkmate:dev}
PORT=${ROUNDTRIP_PORT:-18081}
PROJECT=${ROUNDTRIP_PROJECT:-checkmate-roundtrip}
KEEP=${ROUNDTRIP_KEEP:-0}

for c in docker curl jq; do
    command -v "$c" >/dev/null 2>&1 || { echo "roundtrip: manca $c" >&2; exit 2; }
done

work=$(mktemp -d)
token() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
API_TOKEN=$(token)
ADMIN_TOKEN=$(token)
cat > "$work/.env" <<EOF
API_TOKEN=$API_TOKEN
ADMIN_TOKEN=$ADMIN_TOKEN
ALLOWED_HOSTS=localhost,127.0.0.1
CHECKMATE_IMAGE=$IMAGE
CHECKMATE_PORT=$PORT
DB_TYPE=SQLITE
DB_NAME=/data/checkmate.db
DB_USER=checkmate
DB_PASSWORD=$(token)
EOF

dc() {
    docker compose -p "$PROJECT" --project-directory "$work" -f "$repo/docker-compose.yml" \
        --profile test --profile postgres --profile mysql "$@"
}

fine() {
    code=$?
    if [ "$code" -ne 0 ]; then
        echo "roundtrip: FALLITO (codice $code)" >&2
        dc logs --no-color --tail 40 checkmate >&2 || true
    fi
    if [ "$KEEP" != "1" ]; then
        dc down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
    exit "$code"
}
trap fine EXIT INT TERM

passo() { echo "roundtrip: $*"; }
fallisci() { echo "roundtrip: ERRORE: $*" >&2; exit 1; }

base="http://127.0.0.1:$PORT"
api() {
    tok=$1; metodo=$2; percorso=$3; shift 3
    curl -fsS -X "$metodo" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
        --max-time 600 "$@" "$base$percorso"
}

# vars_di <db>: le variabili del database per "docker compose run" (il
# servizio è configurato su SQLite).
vars_di() {
    case "$1" in
        postgres) echo "-e DB_TYPE=POSTGRES -e DB_HOST=postgres -e DB_NAME=checkmate" ;;
        mysql)    echo "-e DB_TYPE=MYSQL -e DB_HOST=mysql -e DB_NAME=checkmate" ;;
    esac
}

passo "avvio di $IMAGE con Postgres e MySQL (progetto $PROJECT)"
dc up -d --no-build --wait --wait-timeout 240

passo "popolamento del database SQLite"
grande=$(head -c 49152 /dev/urandom | od -An -tx1 | tr -d ' \n')  # 96 KiB di testo
wf=$(jq -n --arg v "$grande" '{
  name: "roundtrip backup",
  nodes: [
    {key: "ports", name: "Porte", plugin_id: "port-scan@subprocess", config: {host: "web", ports: "80"}},
    {key: "headers", name: "Header", plugin_id: "http-headers@subprocess", config: {url: "http://web/"}},
    {key: "grande", name: "Output grande", plugin_id: "constant@subprocess", config: {value: $v}}
  ],
  edges: []}' | api "$API_TOKEN" POST /api/workflows -d @-)
wf_id=$(printf '%s\n' "$wf" | jq -r .id)
# Host e asset PRIMA del run: il workflow ha per bersaglio "web" e il run crea da
# sé l'asset "web". Crearlo dopo darebbe 409; creandolo prima, il run lo trova
# già presente (0 asset nuovi) e conserva owner/tag/criticità.
api "$API_TOKEN" POST /api/hosts/ -d '{"ip":"192.0.2.10","alias":"gateway"}' >/dev/null
api "$API_TOKEN" POST /api/assets -d '{"host":"web","owner":"ops","tags":["prod"],"criticality":"high","notes":"bersaglio di prova"}' >/dev/null
stato=$(api "$API_TOKEN" POST "/api/workflows/$wf_id/run" | jq -r .status)
[ "$stato" = "SUCCESS" ] || fallisci "run del workflow: $stato"
api "$ADMIN_TOKEN" PUT /api/settings/sla -d '{"critical":5,"high":20,"medium":60,"low":0,"info":0}' >/dev/null

# conti <file>: la riga di chiusura del backup, con le righe per tabella.
conti() { dc exec -T checkmate sh -c "gzip -dc '$1' | tail -n 1" | jq -cS .rows; }

passo "backup da SQLite"
dc exec -T checkmate checkmate backup --out /data/rt-sqlite.jsonl.gz --runs --audit
atteso=$(conti /data/rt-sqlite.jsonl.gz)
echo "  $atteso"

for db in postgres mysql; do
    vars=$(vars_di "$db")
    passo "ripristino in $db (vuoto)"
    # shellcheck disable=SC2086
    dc run --rm --no-deps -T $vars checkmate restore --in /data/rt-sqlite.jsonl.gz | sed 's/^/  /'
    # shellcheck disable=SC2086
    dc run --rm --no-deps -T $vars checkmate backup --out "/data/rt-$db.jsonl.gz" --runs --audit >/dev/null
    ottenuto=$(conti "/data/rt-$db.jsonl.gz")
    [ "$ottenuto" = "$atteso" ] || fallisci "$db: conti diversi dopo il ripristino: $ottenuto"
    passo "$db: conti identici"
done

# 4. Il server sui database ripristinati: ricarica i plugin dal DB e scrive
# righe nuove (su Postgres le sequenze vanno riallineate dal ripristino).
for db in postgres mysql; do
    vars=$(vars_di "$db")
    passo "server su $db ripristinato"
    dc stop checkmate >/dev/null
    # shellcheck disable=SC2086
    id=$(dc run -d --no-deps $vars -p "127.0.0.1:$((PORT + 1)):8080" checkmate)
    ok=0
    for _ in $(seq 1 60); do
        if curl -fsS "http://127.0.0.1:$((PORT + 1))/health" >/dev/null 2>&1; then ok=1; break; fi
        sleep 2
    done
    [ "$ok" = 1 ] || { docker logs "$id" 2>&1 | tail -20 >&2; docker rm -f "$id" >/dev/null; fallisci "$db: il server non risponde"; }
    b2="http://127.0.0.1:$((PORT + 1))"
    n=$(curl -fsS -H "Authorization: Bearer $API_TOKEN" "$b2/api/plugins" | jq '[.[] | select(.runtime == "subprocess")] | length')
    run=$(curl -fsS -m 600 -X POST -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' "$b2/api/workflows/$wf_id/run" | jq -r .status)
    host=$(curl -fsS -X POST -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' "$b2/api/hosts/" -d '{"ip":"192.0.2.11","alias":"dopo"}' | jq -r .id)
    docker rm -f "$id" >/dev/null
    [ "$n" -gt 0 ] || fallisci "$db: nessun plugin caricato dal database ripristinato"
    [ "$run" = "SUCCESS" ] || fallisci "$db: run dopo il ripristino $run"
    [ "$host" = "2" ] || fallisci "$db: il nuovo host ha id $host invece di 2 (sequenza non riallineata?)"
    passo "$db: $n plugin, run $run, nuovo host id $host"
done

passo "OK"
