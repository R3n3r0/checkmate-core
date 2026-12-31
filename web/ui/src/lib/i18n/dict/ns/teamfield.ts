// Namespace "teamfield": il campo team (TeamField, TeamChip) e il dialogo
// del token API (TokenDialog).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "tfd.teamTitle": "Team {team}: the people on the team see and manage it",
    "tfd.commonTitle": "Common: everyone sees it, an administrator changes it",
    "tfd.common": "common",
    "tfd.team": "Team",
    "tfd.placeholder": "team (empty: common)",
    "tfd.inputTitle": "The team that sees and manages the resource; empty: common, everyone sees it",
    "tfd.choose": "choose the team",

    "tk.adminTitle": "The administration token is needed",
    "tk.apiTitle": "API token required",
    "tk.desc": "The token is sent as the Authorization: Bearer header and stays saved in this browser.",
    "tk.serverMsg": "Server message:",
    "tk.sso": "Sign in with SSO",
    "tk.cancel": "Cancel",
    "tk.useRetry": "Use token and retry",
  },
  it: {
    "tfd.teamTitle": "Team {team}: lo vedono e lo gestiscono le persone del team",
    "tfd.commonTitle": "Comune: lo vedono tutti, lo modifica un amministratore",
    "tfd.common": "comune",
    "tfd.team": "Team",
    "tfd.placeholder": "team (vuoto: comune)",
    "tfd.inputTitle": "Il team che vede e gestisce la risorsa; vuoto: comune, la vedono tutti",
    "tfd.choose": "scegli il team",

    "tk.adminTitle": "Serve il token di amministrazione",
    "tk.apiTitle": "Token API richiesto",
    "tk.desc": "Il token viene inviato come header Authorization: Bearer e resta salvato in questo browser.",
    "tk.serverMsg": "Messaggio del server:",
    "tk.sso": "Accedi con SSO",
    "tk.cancel": "Annulla",
    "tk.useRetry": "Usa token e riprova",
  },
};
