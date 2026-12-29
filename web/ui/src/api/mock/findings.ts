import type { Finding, Severity } from "../types";
import { hostOf } from "@/lib/hosts";
import { H, ago } from "./common";

/* ---------- findings ---------- */

interface Tpl {
  kind: string;
  key: string;
  severity: Severity;
  title: string;
  detail: string;
  port?: number;
  protocol?: string;
  evidence: Record<string, unknown>;
  references?: string[];
}

const TEMPLATES: Tpl[] = [
  {
    kind: "cve",
    key: "CVE-2024-6387",
    severity: "critical",
    title: "OpenSSH 8.2p1 vulnerabile a regreSSHion (CVE-2024-6387)",
    detail: "Race condition nel gestore SIGALRM di sshd che consente esecuzione di codice remoto non autenticato. Aggiornare a OpenSSH 9.8p1 o successivo.",
    port: 22,
    protocol: "tcp",
    evidence: { banner: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", detected_version: "8.2p1" },
    references: ["https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "https://www.qualys.com/regresshion-cve-2024-6387/"],
  },
  {
    kind: "cve",
    key: "CVE-2021-44228",
    severity: "critical",
    title: "Apache Log4j2 JNDI injection (Log4Shell)",
    detail: "L'header X-Api-Version viene registrato da Log4j 2.14: lookup JNDI remoto possibile. Aggiornare a 2.17.1+.",
    port: 8080,
    protocol: "tcp",
    evidence: { header: "X-Api-Version", payload_echo: true, server: "Jetty(9.4.43.v20210629)" },
    references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://logging.apache.org/log4j/2.x/security.html"],
  },
  {
    kind: "open-port",
    key: "tcp/8080",
    severity: "high",
    title: "Porta 8080/tcp aperta e non prevista dal baseline",
    detail: "Il servizio non compare nell'inventario autorizzato. Verificare se è un servizio di debug lasciato attivo.",
    port: 8080,
    protocol: "tcp",
    evidence: { state: "open", rtt_ms: 3, baseline: [22, 443] },
  },
  {
    kind: "tls-certificate",
    key: "expiry",
    severity: "high",
    title: "Certificato TLS in scadenza fra 6 giorni",
    detail: "Il certificato presentato su 443 scade il prossimo lunedì. Rinnovarlo e verificare l'automazione ACME.",
    port: 443,
    protocol: "tcp",
    evidence: { subject: "CN=web.esempio.it", issuer: "R11", not_after: ago(-6 * 24 * H), days_left: 6 },
  },
  {
    kind: "http-header",
    key: "strict-transport-security",
    severity: "medium",
    title: "Header Strict-Transport-Security assente",
    detail: "Senza HSTS un attaccante in rete può forzare il downgrade a HTTP alla prima visita.",
    port: 443,
    protocol: "tcp",
    evidence: { url: "https://web.esempio.it/", status: 200, headers: { server: "nginx/1.18.0", "x-frame-options": "DENY" } },
    references: ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
  },
  {
    kind: "ssh-algorithm",
    key: "kex/diffie-hellman-group1-sha1",
    severity: "medium",
    title: "SSH accetta lo scambio chiavi diffie-hellman-group1-sha1",
    detail: "Algoritmo con gruppo da 1024 bit, considerato debole. Rimuoverlo da KexAlgorithms.",
    port: 22,
    protocol: "tcp",
    evidence: { kex_algorithms: ["curve25519-sha256", "diffie-hellman-group14-sha256", "diffie-hellman-group1-sha1"] },
  },
  {
    kind: "dns-mail",
    key: "dmarc",
    severity: "low",
    title: "Record DMARC con policy p=none",
    detail: "La policy non blocca né mette in quarantena i messaggi falsificati.",
    evidence: { record: "v=DMARC1; p=none; rua=mailto:dmarc@esempio.it" },
    references: ["https://dmarc.org/overview/"],
  },
  {
    kind: "http-header",
    key: "server-version",
    severity: "low",
    title: "Il server espone la versione nell'header Server",
    detail: "nginx/1.18.0: informazione utile a chi cerca vulnerabilità note. Impostare server_tokens off.",
    port: 443,
    protocol: "tcp",
    evidence: { server: "nginx/1.18.0" },
  },
  {
    kind: "open-port",
    key: "tcp/22",
    severity: "info",
    title: "SSH raggiungibile (porta 22/tcp)",
    detail: "Porta prevista dal baseline.",
    port: 22,
    protocol: "tcp",
    evidence: { state: "open" },
  },
  {
    kind: "smb",
    key: "smbv1",
    severity: "high",
    title: "SMBv1 abilitato",
    detail: "Protocollo obsoleto, vettore di EternalBlue. Disabilitarlo.",
    port: 445,
    protocol: "tcp",
    evidence: { dialects: ["NT LM 0.12", "SMB 2.1"] },
    references: ["https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"],
  },
];

const ASSETS = ["10.0.4.12", "10.0.4.13", "10.0.7.2", "web.esempio.it", "10.0.7.9", "192.168.10.5", "esempio.it"];

// Come i plugin veri, quelli HTTP e TLS riportano l'asset come URL o
// host:porta: la stessa macchina compare con più endpoint (vista per host).
function assetFor(a: number, tpl: Tpl): string {
  const host = ASSETS[a];
  if (tpl.kind === "http-header") return tpl.key === "server-version" ? `https://${host}` : `https://${host}/`;
  if (tpl.kind === "tls-certificate") return `${host}:443`;
  if (tpl.kind === "cve" && tpl.port === 8080) return `http://${host}:8080/`;
  return host;
}

function fp(i: number) {
  return (0x9e3779b9 * (i + 7)).toString(16).padStart(8, "0").slice(-8) + "c0ffee" + i.toString(16).padStart(4, "0");
}

export const MOCK_FINDINGS: Finding[] = (() => {
  const out: Finding[] = [];
  let id = 1;
  // Combinazioni asset × template plausibili: non ogni asset ha ogni problema.
  const pick: [number, number][] = [
    [0, 0], [1, 0], [0, 2], [0, 5], [0, 8], [1, 8], [1, 5],
    [2, 1], [2, 2], [3, 3], [3, 4], [3, 7], [2, 8],
    [4, 8], [4, 5], [5, 9], [5, 8], [6, 6], [3, 5], [2, 7],
  ];
  pick.forEach(([a, t], i) => {
    const tpl = TEMPLATES[t];
    const resolved = i % 6 === 5;
    const first = (i * 37 + 5) * H;
    const last = (i % 4) * H + 20 * 60_000;
    const asset = assetFor(a, tpl);
    out.push({
      id: id++,
      fingerprint: fp(i),
      workflow_id: (i % 2) + 1,
      asset,
      host: hostOf(asset),
      kind: tpl.kind,
      key: tpl.key,
      severity: tpl.severity,
      title: tpl.title,
      detail: tpl.detail,
      port: tpl.port,
      protocol: tpl.protocol,
      evidence: tpl.evidence,
      references: tpl.references ?? [],
      status: resolved ? "resolved" : "open",
      first_seen: ago(first),
      last_seen: ago(last),
      resolved_at: resolved ? ago(last - 10 * 60_000 > 0 ? 6 * H : H) : null,
      last_run_id: 300 - (i % 5),
    });
  });
  return out;
})();
