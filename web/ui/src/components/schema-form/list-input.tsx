// Il testo di una lista resta locale mentre si scrive: convertirlo a ogni
// tasto mangerebbe la virgola appena digitata.

import { useEffect, useState } from "react";
import { Input } from "@/components/ui/input";
import { formatList, parseList } from "@/features/schema/schema";
import { useT } from "@/lib/i18n";

export function ListInput({ id, value, numeric, onChange }: { id: string; value: unknown; numeric: boolean; onChange: (v: (string | number)[]) => void }) {
  const t = useT();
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
      placeholder={numeric ? t("form.listNumericPh") : t("form.listTextPh")}
      onChange={(e) => {
        setText(e.target.value);
        onChange(parseList(e.target.value, numeric));
      }}
    />
  );
}
