import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useT } from "@/lib/i18n";

type Props = {
  allowHttp: boolean;
  setAllowHttp: (v: boolean) => void;
  canEdit: boolean;
  isHttp: boolean;
};

// Interruttore per consentire http verso un endpoint locale senza TLS.
export function HttpSwitch({ allowHttp, setAllowHttp, canEdit, isHttp }: Props) {
  const t = useT();
  return (
    <div className="flex items-start gap-3">
      <Switch id="llm-http" checked={allowHttp} onCheckedChange={setAllowHttp} disabled={!canEdit} />
      <div className="space-y-1">
        <Label htmlFor="llm-http">{t("llm.allowHttp")}</Label>
        <p className="text-[11px] text-muted-foreground">
          {t("llm.allowHttpHint")}
          {isHttp && !allowHttp && <span className="text-sev-medium">{t("llm.httpWarn")}</span>}
        </p>
      </div>
    </div>
  );
}
