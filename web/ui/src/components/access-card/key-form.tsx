import { useState } from "react";
import { Copy, Loader2, Plus } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApiMutation } from "@/hooks/api";
import { api } from "@/api/client";
import { tr, useT } from "@/lib/i18n";

/** Form di creazione di un token API e banner che mostra il token una volta. */
export function KeyForm() {
  const t = useT();
  const [name, setName] = useState("");
  const [role, setRole] = useState("operator");
  const [teams, setTeams] = useState("");
  const [days, setDays] = useState("90");
  const [created, setCreated] = useState<string | null>(null);
  const create = useApiMutation(
    () => {
      const list = teams
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      return api<{ token: string }>("/api/admin/api-keys", {
        method: "POST",
        json: { name, role, per_team: list.length > 0, teams: list, expires_days: Number(days) || 0 },
      });
    },
    { invalidate: ["api-keys"], success: tr("acc.created") },
  );

  return (
    <>
      <form
        className="grid gap-2 sm:grid-cols-[1fr_9rem_1fr_6rem_auto] sm:items-end"
        onSubmit={async (e) => {
          e.preventDefault();
          const r = await create.mutateAsync(undefined).catch(() => null);
          if (r?.token) {
            setCreated(r.token);
            setName("");
            setTeams("");
          }
        }}
      >
        <div className="space-y-1">
          <Label htmlFor="key-name">{t("acc.name")}</Label>
          <Input id="key-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t("acc.namePh")} required maxLength={100} />
        </div>
        <div className="space-y-1">
          <Label>{t("acc.role")}</Label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="operator">operator</SelectItem>
              <SelectItem value="viewer">viewer</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="key-teams">{t("acc.teamsOpt")}</Label>
          <Input id="key-teams" value={teams} onChange={(e) => setTeams(e.target.value)} placeholder="web, mobile" className="font-mono" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="key-days">{t("acc.days")}</Label>
          <Input id="key-days" type="number" min={1} max={366} value={days} onChange={(e) => setDays(e.target.value)} />
        </div>
        <Button type="submit" disabled={create.isPending || !name.trim()}>
          {create.isPending ? <Loader2 className="animate-spin" /> : <Plus />} {t("acc.create")}
        </Button>
      </form>

      {created && (
        <div className="space-y-2 rounded-md border border-primary/40 bg-primary/5 p-3 text-sm">
          <p>{t("acc.copyNow")}</p>
          <div className="flex gap-2">
            <Input readOnly value={created} className="font-mono" onFocus={(e) => e.currentTarget.select()} />
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                void navigator.clipboard?.writeText(created).then(() => toast.success(tr("acc.copied")));
              }}
            >
              <Copy /> {t("acc.copy")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setCreated(null)}>
              {t("acc.done")}
            </Button>
          </div>
        </div>
      )}
    </>
  );
}
