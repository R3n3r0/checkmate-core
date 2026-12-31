import { useState } from "react";
import { Eye, EyeOff, Moon, RefreshCw, Sun } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { LlmSettingsCard } from "@/components/LlmSettingsCard";
import { SlaSettingsCard } from "@/components/SlaSettingsCard";
import { ApprovalsNotifyCard } from "@/components/ApprovalsNotifyCard";
import { AccessCard } from "@/components/AccessCard";
import { PolicyCard } from "@/components/PolicyCard";
import { getToken, setToken } from "@/api/client";
import { probe, useMode } from "@/api/mode";
import { useTheme } from "@/lib/theme";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

const ABOUT = [
  ["set.about.contract.t", "set.about.contract.d"],
  ["set.about.gui.t", "set.about.gui.d"],
  ["set.about.engine.t", "set.about.engine.d"],
  ["set.about.finding.t", "set.about.finding.d"],
  ["set.about.trust.t", "set.about.trust.d"],
];

export default function Settings() {
  const t = useT();
  const [token, setTok] = useState(getToken());
  const [show, setShow] = useState(false);
  const { theme, setTheme } = useTheme();
  const mode = useMode();
  const qc = useQueryClient();

  return (
    <>
      <PageHeader title={t("nav.settings")} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">{t("set.tokenTitle")}</CardTitle>
            <CardDescription>{t("set.tokenDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                setToken(token);
                void qc.invalidateQueries();
                toast.success(token.trim() ? t("set.tokenSaved") : t("set.tokenRemoved"));
              }}
            >
              <div className="relative flex-1">
                <Input type={show ? "text" : "password"} autoComplete="off" value={token} onChange={(e) => setTok(e.target.value)} placeholder={t("set.tokenPh")} className="pr-9 font-mono" />
                <button type="button" className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground" onClick={() => setShow(!show)} aria-label={show ? t("set.hide") : t("set.show")}>
                  {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
              <Button type="submit">{t("set.save")}</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-sm">{t("set.appearanceConn")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex gap-2">
              {(["dark", "light"] as const).map((th) => (
                <button
                  key={th}
                  type="button"
                  onClick={() => setTheme(th)}
                  className={cn("flex flex-1 items-center justify-center gap-2 rounded-md border px-3 py-2 text-sm", theme === th ? "border-primary bg-primary/10" : "hover:bg-accent")}
                >
                  {th === "dark" ? <Moon className="size-4" /> : <Sun className="size-4" />} {th === "dark" ? t("set.dark") : t("set.light")}
                </button>
              ))}
            </div>
            <div className="flex items-center justify-between rounded-md border px-3 py-2 text-sm">
              <span>
                {t("set.mode")} <b>{mode === "live" ? t("set.modeLive") : mode === "demo" ? t("set.modeDemo") : t("set.modeConnecting")}</b>
              </span>
              <Button
                variant="outline"
                size="sm"
                onClick={async () => {
                  await probe();
                  void qc.invalidateQueries();
                }}
              >
                <RefreshCw /> {t("set.retry")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <LlmSettingsCard />
        <SlaSettingsCard />
        <ApprovalsNotifyCard />
        <AccessCard />
        <PolicyCard />
      </div>

      <h3 className="mt-8 mb-3 text-sm font-semibold">{t("set.about")}</h3>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {ABOUT.map(([tk, dk]) => (
          <Card key={tk} className="gap-1 py-4">
            <CardHeader className="px-4">
              <CardTitle className="text-sm">{t(tk)}</CardTitle>
            </CardHeader>
            <CardContent className="px-4 text-xs text-muted-foreground">{t(dk)}</CardContent>
          </Card>
        ))}
      </div>
      <p className="mt-6 text-xs text-muted-foreground">
        {t("set.footerPre")}<a className="text-primary hover:underline" href="/docs/index.html">/docs</a>
      </p>
    </>
  );
}
