// Il testo di una lista resta locale mentre si scrive: convertirlo a ogni
// tasto mangerebbe la virgola appena digitata.

import { useEffect, useState } from "react";
import { Input } from "@/components/ui/input";
import { formatList, parseList } from "@/features/schema/schema";

export function ListInput({ id, value, numeric, onChange }: { id: string; value: unknown; numeric: boolean; onChange: (v: (string | number)[]) => void }) {
  const [text, setText] = useState(formatList(value));
  useEffect(() => {
    const ext = formatList(value);
    if (ext !== formatList(parseList(text, numeric))) setText(ext);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);
  return (
    <Input
      id={id}
      value={text}
      placeholder={numeric ? "es. 22, 80, 443" : "es. ops@esempio.it, soc@esempio.it"}
      onChange={(e) => {
        setText(e.target.value);
        onChange(parseList(e.target.value, numeric));
      }}
    />
  );
}
