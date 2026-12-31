// Namespace "enums": le etichette degli enum che compaiono ovunque nei badge e
// nelle tabelle — gravità, criticità, stati di asset/approvazione/ingaggio,
// ruoli e stati di triage. Le chiavi rispecchiano i valori del server.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "severity.critical": "Critical",
    "severity.high": "High",
    "severity.medium": "Medium",
    "severity.low": "Low",
    "severity.info": "Info",

    "criticality.critical": "Critical",
    "criticality.high": "High",
    "criticality.medium": "Medium",
    "criticality.low": "Low",

    "asset.status.discovered": "Discovered",
    "asset.status.confirmed": "Confirmed",
    "asset.status.excluded": "Excluded",

    "approval.status.pending": "Pending",
    "approval.status.approved": "Approved",
    "approval.status.rejected": "Rejected",
    "approval.status.expired": "Expired",
    "approval.status.cancelled": "Cancelled",

    "approval.via.console": "from the console",
    "approval.via.link": "via a signed link",
    "approval.via.timeout": "on timeout",
    "approval.via.system": "by the system",

    "engagement.status.draft": "draft",
    "engagement.status.attivo": "active",
    "engagement.status.sospeso": "suspended",
    "engagement.status.chiuso": "closed",

    "role.admin": "Administrator",
    "role.operator": "Operator",
    "role.viewer": "Read-only",

    "run.status.SUCCESS": "Succeeded",
    "run.status.FAILED": "Failed",
    "run.status.RUNNING": "Running",
    "run.status.PENDING": "Pending",
    "run.status.SKIPPED": "Skipped",
    "run.status.WAITING": "Awaiting approval",

    "triage.state.none": "To review",
    "triage.state.acknowledged": "Acknowledged",
    "triage.state.accepted_risk": "Accepted risk",
    "triage.state.false_positive": "False positive",
    "triage.state.fixed_pending_verification": "Fixed, to verify",

    "triage.short.none": "to review",
    "triage.short.acknowledged": "acknowledged",
    "triage.short.accepted_risk": "accepted",
    "triage.short.false_positive": "false positives",
    "triage.short.fixed_pending_verification": "to verify",

    "triage.cause.expired": "acceptance expired",
    "triage.cause.resolved": "resolved by a run",
    "triage.cause.seen_again": "seen again by a run",
    "triage.cause.escalated": "severity raised",

    "triage.filter.active": "Active",
    "triage.filter.all": "Any triage",
    "triage.filter.suppressed": "Accepted and false positives",
  },
  it: {
    "severity.critical": "Critica",
    "severity.high": "Alta",
    "severity.medium": "Media",
    "severity.low": "Bassa",
    "severity.info": "Info",

    "criticality.critical": "Critica",
    "criticality.high": "Alta",
    "criticality.medium": "Media",
    "criticality.low": "Bassa",

    "asset.status.discovered": "Scoperto",
    "asset.status.confirmed": "Confermato",
    "asset.status.excluded": "Escluso",

    "approval.status.pending": "In attesa",
    "approval.status.approved": "Approvata",
    "approval.status.rejected": "Rifiutata",
    "approval.status.expired": "Scaduta",
    "approval.status.cancelled": "Annullata",

    "approval.via.console": "dalla console",
    "approval.via.link": "con un link firmato",
    "approval.via.timeout": "per scadenza",
    "approval.via.system": "dal sistema",

    "engagement.status.draft": "bozza",
    "engagement.status.attivo": "attivo",
    "engagement.status.sospeso": "sospeso",
    "engagement.status.chiuso": "chiuso",

    "role.admin": "Amministratore",
    "role.operator": "Operatore",
    "role.viewer": "Sola lettura",

    "run.status.SUCCESS": "Riuscito",
    "run.status.FAILED": "Fallito",
    "run.status.RUNNING": "In corso",
    "run.status.PENDING": "In attesa",
    "run.status.SKIPPED": "Saltato",
    "run.status.WAITING": "In approvazione",

    "triage.state.none": "Da valutare",
    "triage.state.acknowledged": "Presa in carico",
    "triage.state.accepted_risk": "Rischio accettato",
    "triage.state.false_positive": "Falso positivo",
    "triage.state.fixed_pending_verification": "Corretto, da verificare",

    "triage.short.none": "da valutare",
    "triage.short.acknowledged": "in carico",
    "triage.short.accepted_risk": "accettati",
    "triage.short.false_positive": "falsi positivi",
    "triage.short.fixed_pending_verification": "da verificare",

    "triage.cause.expired": "accettazione scaduta",
    "triage.cause.resolved": "risolto da un run",
    "triage.cause.seen_again": "ancora visto da un run",
    "triage.cause.escalated": "gravità salita",

    "triage.filter.active": "Attivi",
    "triage.filter.all": "Ogni triage",
    "triage.filter.suppressed": "Accettati e falsi positivi",
  },
};
