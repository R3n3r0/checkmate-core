import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/states";
import { useT } from "@/lib/i18n";

export default function NotFound() {
  const t = useT();
  return (
    <EmptyState title={t("auth.notFound")} className="mt-10">
      <Button asChild size="sm" className="mt-2">
        <Link to="/">{t("auth.backDash")}</Link>
      </Button>
    </EmptyState>
  );
}
