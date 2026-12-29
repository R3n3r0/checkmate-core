import type { Plugin } from "../types";
import { PLUGINS_SCAN } from "./plugins-scan";
import { PLUGINS_PIPELINE } from "./plugins-pipeline";
import { PLUGINS_BUILTIN } from "./plugins-builtin";

export const MOCK_PLUGINS: Plugin[] = [...PLUGINS_SCAN, ...PLUGINS_PIPELINE, ...PLUGINS_BUILTIN];
