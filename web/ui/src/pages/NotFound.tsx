import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/states";

export default function NotFound() {
  return (
    <EmptyState title="Pagina non trovata" className="mt-10">
      <Button asChild size="sm" className="mt-2">
        <Link to="/">Torna alla dashboard</Link>
      </Button>
    </EmptyState>
  );
}
