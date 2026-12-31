// Setup dei test: la console è bilingue (inglese di default). I test di logica
// asseriscono le stringhe italiane, quindi qui si fissa la lingua attiva su
// "it" prima che i moduli di lib la leggano via tr().
import { setActiveLocale } from "@/lib/i18n";

setActiveLocale("it");
