// Rendering delle schede Markdown dei plugin. Niente HTML grezzo (skipHtml,
// nessun rehype-raw), niente immagini remote (diventano link), link esterni
// solo http(s) in una scheda nuova; "nome.md" apre la scheda di quel plugin
// dentro la console. Stili minimi con le variabili del tema: niente
// plugin typography, niente script inline (CSP).

import { memo } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { ExternalLink } from "lucide-react";
import { classifyHref } from "./docs";

function MarkdownImpl({ source, onCard }: { source: string; onCard?: (name: string) => void }) {
  const components: Components = {
    h1: ({ children }) => <h2 className="mt-6 mb-2 text-lg font-semibold first:mt-0">{children}</h2>,
    h2: ({ children }) => <h3 className="mt-6 mb-2 border-b pb-1 text-base font-semibold first:mt-0">{children}</h3>,
    h3: ({ children }) => <h4 className="mt-4 mb-1.5 text-sm font-semibold">{children}</h4>,
    h4: ({ children }) => <h5 className="mt-3 mb-1 text-sm font-medium">{children}</h5>,
    p: ({ children }) => <p className="my-2 leading-relaxed">{children}</p>,
    ul: ({ children }) => <ul className="my-2 list-disc space-y-1 pl-5">{children}</ul>,
    ol: ({ children }) => <ol className="my-2 list-decimal space-y-1 pl-5">{children}</ol>,
    li: ({ children }) => <li className="leading-relaxed">{children}</li>,
    blockquote: ({ children }) => <blockquote className="my-3 border-l-2 border-primary/50 pl-3 text-muted-foreground">{children}</blockquote>,
    hr: () => <hr className="my-4 border-border" />,
    strong: ({ children }) => <strong className="font-semibold text-foreground">{children}</strong>,
    table: ({ children }) => (
      <div className="my-3 overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-xs">{children}</table>
      </div>
    ),
    thead: ({ children }) => <thead className="bg-muted/60">{children}</thead>,
    th: ({ children }) => <th className="border-b px-2 py-1.5 text-left font-medium">{children}</th>,
    td: ({ children }) => <td className="border-b px-2 py-1.5 align-top last:border-b-0">{children}</td>,
    pre: ({ children }) => <pre className="my-3 overflow-x-auto rounded-md border bg-muted/50 p-3 font-mono text-xs leading-relaxed [&_code]:bg-transparent [&_code]:p-0">{children}</pre>,
    code: ({ children }) => <code className="rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]">{children}</code>,
    img: ({ alt, src }) => {
      const l = classifyHref(typeof src === "string" ? src : "");
      return l.kind === "external" ? (
        <a href={l.href} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline">
          [immagine: {alt || l.href}]
        </a>
      ) : (
        <span className="text-muted-foreground">[immagine: {alt}]</span>
      );
    },
    a: ({ href, children }) => {
      const l = classifyHref(href);
      if (l.kind === "external") {
        return (
          <a href={l.href} target="_blank" rel="noopener noreferrer" className="inline-flex items-baseline gap-0.5 text-primary hover:underline">
            {children}
            <ExternalLink className="size-3 self-center" />
          </a>
        );
      }
      if (l.kind === "card" && onCard) {
        return (
          <button type="button" className="text-primary hover:underline" onClick={() => onCard(l.name)}>
            {children}
          </button>
        );
      }
      return <span className="underline decoration-dotted underline-offset-2">{children}</span>;
    },
  };
  return (
    <div className="text-sm text-foreground/90">
      <ReactMarkdown remarkPlugins={[remarkGfm]} skipHtml components={components}>
        {source}
      </ReactMarkdown>
    </div>
  );
}

export const Markdown = memo(MarkdownImpl);
