// Area per un valore JSON libero: segnala la sintassi non valida senza
// propagare il valore finché non torna parsabile.

import { useState } from "react";
import { Textarea } from "@/components/ui/textarea";

export function JsonInput({ id, value, onChange }: { id: string; value: unknown; onChange: (v: unknown) => void }) {
  const [text, setText] = useState(value === undefined ? "" : JSON.stringify(value, null, 2));
  const [bad, setBad] = useState(false);
  return (
    <Textarea
      id={id}
      rows={4}
      className="font-mono text-xs"
      aria-invalid={bad}
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        if (!e.target.value.trim()) {
          setBad(false);
          onChange(undefined);
          return;
        }
        try {
          onChange(JSON.parse(e.target.value));
          setBad(false);
        } catch {
          setBad(true);
        }
      }}
    />
  );
}
