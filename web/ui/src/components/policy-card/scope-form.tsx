import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { MAX_TARGETS, parseTargets, scopeFormError, type ScopeForm } from "@/lib/policy";
import { useT } from "@/lib/i18n";

export function ScopeFormView({
  initial,
  isNew,
  pending,
  onCancel,
  onSubmit,
}: {
  initial: ScopeForm;
  isNew: boolean;
  pending: boolean;
  onCancel: () => void;
  onSubmit: (f: ScopeForm) => void;
}) {
  const t = useT();
  const [f, setF] = useState(initial);
  const set = (patch: Partial<ScopeForm>) => setF((cur) => ({ ...cur, ...patch }));
  const err = scopeFormError(f);
  const n = parseTargets(f.targets).targets.length;

  return (
    <form
      className="space-y-3 rounded-md border p-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) onSubmit(f);
      }}
    >
      <div className="grid gap-2 sm:grid-cols-[1fr_1fr_2fr]">
        <div className="space-y-1">
          <Label htmlFor="scope-name">{t("pol.name")}</Label>
          <Input id="scope-name" value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder={t("pol.scopeNamePh")} required maxLength={100} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="scope-team">{t("pol.teamStar")}</Label>
          <Input id="scope-team" value={f.team} onChange={(e) => set({ team: e.target.value })} placeholder="web" className="font-mono" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="scope-desc">{t("pol.description")}</Label>
          <Input id="scope-desc" value={f.description} onChange={(e) => set({ description: e.target.value })} placeholder={t("pol.scopeDescPh")} maxLength={500} />
        </div>
      </div>
      <div className="space-y-1">
        <Label htmlFor="scope-targets">{t("pol.targetsLabel")}</Label>
        <Textarea
          id="scope-targets"
          value={f.targets}
          onChange={(e) => set({ targets: e.target.value })}
          placeholder={"app.esempio.it\n*.interno.esempio.it\n10.20.0.0/16\n192.0.2.7"}
          className="max-h-64 min-h-24 font-mono text-xs md:text-xs"
          spellCheck={false}
          aria-invalid={!!err && f.targets.trim() !== ""}
        />
        <p className="text-[11px] text-muted-foreground">
          {t("pol.targetsCount", { n })}{n > 0 && t("pol.dupsRemoved")}{t("pol.targetsHint", { max: MAX_TARGETS })}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
        <label className="flex items-center gap-2">
          <Switch size="sm" checked={f.enabled} onCheckedChange={(v) => set({ enabled: v })} />
          {t("pol.active")}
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
