import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { POLICY_EFFECTS, POLICY_ORIGINS, ruleFormError, RULE_OUTCOMES, WINDOW_HELP, type PolicyRuleForm } from "@/lib/policy";
import { useT } from "@/lib/i18n";

export function RuleForm({
  initial,
  isNew,
  pending,
  onCancel,
  onSubmit,
}: {
  initial: PolicyRuleForm;
  isNew: boolean;
  pending: boolean;
  onCancel: () => void;
  onSubmit: (f: PolicyRuleForm) => void;
}) {
  const t = useT();
  const [f, setF] = useState(initial);
  const set = (patch: Partial<PolicyRuleForm>) => setF((cur) => ({ ...cur, ...patch }));
  const flip = (list: string[], v: string, on: boolean) => (on ? [...list, v] : list.filter((x) => x !== v));
  const err = ruleFormError(f);
  const allTeams = f.team.trim() === "*";

  return (
    <form
      className="space-y-3 rounded-md border p-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) onSubmit(f);
      }}
    >
      <div className="grid gap-2 sm:grid-cols-[1fr_2fr]">
        <div className="space-y-1">
          <Label htmlFor="rule-name">{t("pol.name")}</Label>
          <Input id="rule-name" value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder={t("pol.ruleNamePh")} required maxLength={100} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="rule-desc">{t("pol.description")}</Label>
          <Input id="rule-desc" value={f.description} onChange={(e) => set({ description: e.target.value })} placeholder={t("pol.ruleDescPh")} maxLength={500} />
        </div>
      </div>
      <div className="grid gap-2 sm:grid-cols-3">
        <div className="space-y-1">
          <Label htmlFor="rule-team">{t("pol.teamStar")}</Label>
          <Input id="rule-team" value={f.team} onChange={(e) => set({ team: e.target.value })} placeholder="*" className="font-mono" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="rule-except">{t("pol.exceptTeams")}</Label>
          <Input id="rule-except" value={f.exceptTeams} onChange={(e) => set({ exceptTeams: e.target.value })} placeholder="red-team, sec" className="font-mono" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="rule-secrets">{t("pol.secretsRead")}</Label>
          <Input id="rule-secrets" value={f.secrets} onChange={(e) => set({ secrets: e.target.value })} placeholder="SHODAN_KEY, …" className="font-mono" />
        </div>
      </div>
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium">{t("pol.outcome")}</legend>
        <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label={t("pol.outcomeAria")}>
          {RULE_OUTCOMES.map((o) => (
            <button
              key={o.value}
              type="button"
              role="radio"
              aria-checked={f.outcome === o.value}
              onClick={() => set({ outcome: o.value })}
              title={t(o.helpKey)}
              className={cn("rounded-md border px-2 py-0.5 text-xs", f.outcome === o.value ? "border-primary bg-primary/10" : "text-muted-foreground hover:bg-accent")}
            >
              {t(o.labelKey)}
            </button>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">{(() => { const o = RULE_OUTCOMES.find((x) => x.value === f.outcome); return o ? t(o.helpKey) : ""; })()}</p>
      </fieldset>
      <Choices label={t("pol.pluginEffects")} options={POLICY_EFFECTS.map((e) => ({ value: e.value, label: t(`pol.effect.${e.value}`) }))} value={f.effects} onToggle={(v, on) => set({ effects: flip(f.effects, v, on) })} mono />
      <Choices label={t("pol.launchOrigin")} options={POLICY_ORIGINS.map((o) => ({ value: o.value, label: t(`pol.origin.${o.value}`) }))} value={f.origins} onToggle={(v, on) => set({ origins: flip(f.origins, v, on) })} />
      <div className="space-y-1">
        <Label htmlFor="rule-windows">{t("pol.windows")}</Label>
        <Textarea
          id="rule-windows"
          value={f.windows}
          onChange={(e) => set({ windows: e.target.value })}
          placeholder={"lun-ven 08:00-19:00 Europe/Rome\nsab,dom 00:00-24:00 UTC"}
          className="max-h-40 min-h-16 font-mono text-xs md:text-xs"
          spellCheck={false}
          aria-describedby="rule-windows-help"
        />
        <p id="rule-windows-help" className="text-xs text-muted-foreground">
          {t(WINDOW_HELP)}{t("pol.windowHelpSuffix")}
        </p>
        <label className={cn("flex items-center gap-2 text-sm", !f.windows.trim() && "opacity-50")}>
          <Checkbox checked={f.outsideWindows && !!f.windows.trim()} disabled={!f.windows.trim()} onCheckedChange={(v) => set({ outsideWindows: v === true })} />
          {t("pol.outsideWindows")}
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
        <label className={cn("flex items-center gap-2", !allTeams && "opacity-50")} title={allTeams ? undefined : t("pol.sharedWorkflowsTip")}>
          <Checkbox checked={allTeams && f.includeShared} disabled={!allTeams} onCheckedChange={(v) => set({ includeShared: v === true })} />
          {t("pol.sharedWorkflows")}
        </label>
        <label className="flex items-center gap-2">
          <Switch size="sm" checked={f.enabled} onCheckedChange={(v) => set({ enabled: v })} />
          {t("pol.ruleActive")}
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" size="sm" disabled={pending || !!err}>
          {pending ? <Loader2 className="animate-spin" /> : null} {isNew ? t("pol.create") : t("pol.save")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          {t("pol.cancel")}
        </Button>
        {err && <span className="text-xs text-muted-foreground">{err}</span>}
      </div>
    </form>
  );
}

function Choices({
  label,
  options,
  value,
  onToggle,
  mono,
}: {
  label: string;
  options: { value: string; label: string }[];
  value: string[];
  onToggle: (v: string, on: boolean) => void;
  mono?: boolean;
}) {
  return (
    <fieldset className="space-y-1">
      <legend className="text-sm font-medium">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map((o) => {
          const on = value.includes(o.value);
          return (
            <button
              key={o.value}
              type="button"
              aria-pressed={on}
              onClick={() => onToggle(o.value, !on)}
              title={mono ? o.label : o.value}
              className={cn("rounded-md border px-2 py-0.5 text-xs", mono && "font-mono", on ? "border-primary bg-primary/10" : "text-muted-foreground hover:bg-accent")}
            >
              {mono ? o.value : o.label}
            </button>
          );
        })}
      </div>
    </fieldset>
  );
}
