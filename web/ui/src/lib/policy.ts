// Regole di policy (docs/DESIGN-POLICY.md §5 e §6): come la console le
// mostra e le scrive, gli ambiti autorizzati e le modalità del controllo dei
// bersagli per team (passo 6), e la previsione della policy sui nodi di un
// workflow. Le approvazioni da policy arrivano dopo. Il server ricontrolla
// tutto: qui si anticipano solo gli errori più comuni, con un messaggio che
// dice cosa fare.
//
// Questo modulo è un barrel: le definizioni vivono in ./policy/* per dominio,
// e qui si ri-espone l'API pubblica invariata.

export type { PolicyRule, PolicyRuleRequest, NodePolicyPreview, WorkflowPolicyPreview, RuleOutcome } from "./policy/rule-types";
export type { ChipKind, RuleChip } from "./policy/chips";
export { POLICY_EFFECTS, POLICY_ORIGINS, RULE_OUTCOMES, ruleChips } from "./policy/chips";
export type { PolicyRuleForm } from "./policy/rule-form";
export { EMPTY_RULE_FORM, formFromRule, splitList, requestFromForm, withEnabled, ruleFormError } from "./policy/rule-form";
export { MAX_WINDOWS, WINDOW_HELP, splitWindows, windowError } from "./policy/windows";
export { parseTarget } from "./policy/targets";
export type { ScopeForm } from "./policy/scope";
export { MAX_TARGETS, TARGET_CHIPS, isScope, scopeChips, EMPTY_SCOPE_FORM, scopeFormFromRule, requestFromScopeForm, scopeFormError, parseTargets } from "./policy/scope";
export type { TargetMode, TeamTargetMode, TargetModesResponse, ModeRow } from "./policy/modes";
export { TARGET_MODES, targetModeLabel, offeredModes, modeRows, newModeTeam } from "./policy/modes";
export type { DecisionTone } from "./policy/decisions";
export { decisionTone, decisionView, approvalText, blockedNodes, blockedTitle } from "./policy/decisions";
