// Confine d'errore: un'eccezione durante il render di una pagina (o del
// canvas dell'editor) mostra una scheda d'errore invece di lasciare lo
// schermo vuoto. Cambiando resetKey (es. la route) si riprova da capo.

import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RotateCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { tr } from "@/lib/i18n";

interface Props {
  children: ReactNode;
  /** Quando cambia, l'errore si azzera (es. navigando su un'altra pagina). */
  resetKey?: unknown;
  title?: string;
  className?: string;
}

interface State {
  error: Error | null;
  key: unknown;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, key: this.props.resetKey };

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null;
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Errore nel render:", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className={cn("flex h-full items-start justify-center p-6", this.props.className)}>
        <div role="alert" className="w-full max-w-lg space-y-3 rounded-lg border border-sev-critical/40 bg-card p-5 shadow-sm">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <AlertTriangle className="size-4 text-sev-critical" />
            {this.props.title ?? tr("eb.title")}
          </div>
          <pre className="max-h-40 overflow-auto rounded-md bg-muted/60 p-2 font-mono text-xs whitespace-pre-wrap text-muted-foreground">{error.message || String(error)}</pre>
          <div className="flex gap-2">
            <Button size="sm" onClick={() => window.location.reload()}>
              <RotateCw /> {tr("eb.reload")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => this.setState({ error: null })}>
              {tr("eb.retryNoReload")}
            </Button>
          </div>
        </div>
      </div>
    );
  }
}
