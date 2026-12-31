// Namespace "authpages": l'accesso (Login), la pagina non-trovata (NotFound)
// e i link firmati di approvazione (ApproveLink).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "auth.tokenPrompt": "Enter API_TOKEN or ADMIN_TOKEN: token access stays available alongside SSO.",
    "auth.tokenOk": "Token accepted",
    "auth.tokenBad": "Invalid token",
    "auth.loginTitle": "Sign in to checkmate",
    "auth.loginDesc": "Sign in with your organization's account. Your role (admin, operator or viewer) depends on your groups.",
    "auth.ssoBtn": "Sign in with SSO",
    "auth.tokenBtn": "Use an API token",

    "auth.notFound": "Page not found",
    "auth.backDash": "Back to the dashboard",

    "auth.al.header": "checkmate · approval request",
    "auth.al.fallbackTitle": "Approval link",
    "auth.al.incomplete": "The link is incomplete: open it again from the message, in full.",
    "auth.al.errTail": ". If the request is still open, decide from the console's Approvals page.",
    "auth.al.verifying": "Checking the link…",
    "auth.al.requestStatus": "Request {status}",
    "auth.al.by": " by {who}",
    "auth.al.at": ", on {date}",
    "auth.al.outcomeTail": ". The workflow continues on its own: you can close this page.",
    "auth.al.approveWord": "APPROVES",
    "auth.al.rejectWord": "REJECTS",
    "auth.al.linkDecides": "This link {verb} the request. It expires {rel} ({date}) and is valid once only.",
    "auth.al.commentOptional": "Comment (optional)",
    "auth.al.approveLc": "approve",
    "auth.al.rejectLc": "reject",
    "auth.al.confirm": "Confirm: {verb}",
  },
  it: {
    "auth.tokenPrompt": "Inserisci API_TOKEN o ADMIN_TOKEN: l'accesso con token resta disponibile accanto all'SSO.",
    "auth.tokenOk": "Token accettato",
    "auth.tokenBad": "Token non valido",
    "auth.loginTitle": "Accedi a checkmate",
    "auth.loginDesc": "Entra con l'account della tua organizzazione. Il ruolo (admin, operator o viewer) dipende dai tuoi gruppi.",
    "auth.ssoBtn": "Accedi con SSO",
    "auth.tokenBtn": "Usa un token API",

    "auth.notFound": "Pagina non trovata",
    "auth.backDash": "Torna alla dashboard",

    "auth.al.header": "checkmate · richiesta di approvazione",
    "auth.al.fallbackTitle": "Link di approvazione",
    "auth.al.incomplete": "Il link è incompleto: aprilo di nuovo dal messaggio, per intero.",
    "auth.al.errTail": ". Se la richiesta è ancora aperta, decidi dalla pagina Approvazioni della console.",
    "auth.al.verifying": "Verifica del link…",
    "auth.al.requestStatus": "Richiesta {status}",
    "auth.al.by": " da {who}",
    "auth.al.at": ", il {date}",
    "auth.al.outcomeTail": ". Il workflow prosegue da solo: puoi chiudere questa pagina.",
    "auth.al.approveWord": "APPROVA",
    "auth.al.rejectWord": "RIFIUTA",
    "auth.al.linkDecides": "Questo link {verb} la richiesta. Scade {rel} ({date}) e vale una volta sola.",
    "auth.al.commentOptional": "Commento (facoltativo)",
    "auth.al.approveLc": "approva",
    "auth.al.rejectLc": "rifiuta",
    "auth.al.confirm": "Conferma: {verb}",
  },
};
