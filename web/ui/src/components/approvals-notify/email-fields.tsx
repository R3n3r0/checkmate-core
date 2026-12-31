// Pannello SMTP (canale email): host, porta, utente, variabile con la
// password, mittente, modalità TLS, destinatari (uno per riga) e, solo con
// TLS «nessuno», il consenso esplicito all'invio in chiaro.

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { NotifyTls } from "@/api/types";
import { channelFields, TLS_MODES } from "@/lib/approvalsNotify";
import type { FieldProps } from "./types";
import { useT } from "@/lib/i18n";

export function EmailFields({ cfg, set, errors, canEdit, toText, setToText }: FieldProps & { toText: string; setToText: (v: string) => void }) {
  const t = useT();
  if (!channelFields(cfg.channel).email) return null;
  return (
    <div className="space-y-4 rounded-md border p-3">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="an-host">{t("an.smtpHost")}</Label>
          <Input id="an-host" value={cfg.smtp_host ?? ""} onChange={(e) => set("smtp_host", e.target.value)} disabled={!canEdit} autoComplete="off" className="font-mono" aria-invalid={!!errors.smtp_host} />
          {errors.smtp_host && <p className="text-[11px] text-sev-critical">{errors.smtp_host}</p>}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="an-port">{t("an.port")}</Label>
          <Input id="an-port" inputMode="numeric" value={String(cfg.smtp_port ?? 587)} onChange={(e) => set("smtp_port", Number(e.target.value) || 0)} disabled={!canEdit} className="w-28 font-mono" />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="an-user">{t("an.smtpUser")}</Label>
          <Input id="an-user" value={cfg.smtp_user ?? ""} onChange={(e) => set("smtp_user", e.target.value)} disabled={!canEdit} autoComplete="off" className="font-mono" />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="an-pwenv">{t("an.pwEnv")}</Label>
          <Input id="an-pwenv" value={cfg.smtp_password_env ?? ""} onChange={(e) => set("smtp_password_env", e.target.value)} placeholder="es. SMTP_PASSWORD" disabled={!canEdit} autoComplete="off" className="font-mono" />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="an-from">{t("an.from")}</Label>
          <Input id="an-from" value={cfg.from ?? ""} onChange={(e) => set("from", e.target.value)} disabled={!canEdit} autoComplete="off" className="font-mono" aria-invalid={!!errors.from} />
          {errors.from && <p className="text-[11px] text-sev-critical">{errors.from}</p>}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="an-tls">{t("an.tls")}</Label>
          <Select value={cfg.tls ?? "starttls"} onValueChange={(v) => set("tls", v as NotifyTls)} disabled={!canEdit}>
            <SelectTrigger id="an-tls" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {TLS_MODES.map((m) => (
                <SelectItem key={m.value} value={m.value}>
                  {t(m.labelKey)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="an-to">{t("an.recipients")}</Label>
        <Textarea id="an-to" value={toText} onChange={(e) => setToText(e.target.value)} disabled={!canEdit} rows={3} className="font-mono" aria-invalid={!!errors.to} />
        {errors.to && <p className="text-[11px] text-sev-critical">{errors.to}</p>}
      </div>
      {cfg.tls === "none" && (
        <div className="flex items-start gap-3">
          <Switch id="an-insecure" checked={!!cfg.allow_insecure} onCheckedChange={(v) => set("allow_insecure", v)} disabled={!canEdit} />
          <div className="space-y-1">
            <Label htmlFor="an-insecure">{t("an.allowInsecure")}</Label>
            <p className="text-[11px] text-muted-foreground">{t("an.allowInsecureHint")}</p>
          </div>
        </div>
      )}
      {errors.tls && <p className="text-[11px] text-sev-critical">{errors.tls}</p>}
    </div>
  );
}
