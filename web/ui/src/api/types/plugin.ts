/* ---------- plugin ---------- */

export interface JSONSchemaProp {
  type?: "string" | "number" | "integer" | "boolean" | "array" | "object";
  title?: string;
  description?: string;
  default?: unknown;
  enum?: (string | number)[];
  items?: { type?: string; enum?: (string | number)[] };
  format?: string;
  placeholder?: string;
  minimum?: number;
  maximum?: number;
  /** Suggerimento di rendering: "plugin-multiselect" = scelta fra i plugin installati. */
  "x-ui"?: string;
  /** Con x-ui plugin-multiselect: le sole categorie proposte. */
  "x-ui-categories"?: string[];
}

export interface JSONSchema {
  type?: "object";
  properties?: Record<string, JSONSchemaProp>;
  required?: string[];
}

export interface Port {
  name: string;
  type: string;
  description?: string;
  required?: boolean;
}

export interface ResultUI {
  type: "table" | "graph" | "gallery" | "severity" | "text" | "json" | "agent" | "rewoo" | string;
  columns?: string[];
}

export interface Manifest {
  name: string;
  version: string;
  api_version?: number;
  category: string;
  description?: string;
  config_schema?: JSONSchema;
  inputs?: Port[];
  outputs?: Port[];
  ui: ResultUI;
  requires?: string[];
  /** Capability Linux che il plugin chiede: le riceve solo se un amministratore le concede. */
  capabilities?: string[];
  collects?: boolean;
  /** Il plugin riceve un proxy netguard per ogni esecuzione (strumenti che fanno rete da soli). */
  netguard_proxy?: boolean;
  /** Il plugin fa rete anche fuori da netguard (socket raw, strumenti senza il proxy). */
  raw_network?: boolean;
  /** Effetti dichiarati (net:public, net:private, intrusive, reads:all-data, writes:external, secrets, none). Assenti = trattato come net:public + net:private + intrusive. */
  effects?: string[];
  /** Esempi d'uso, già limitati dall'host (plugincontract.MaxExamples…). */
  examples?: PluginExample[];
  /** Descrizione estesa in Markdown, per i plugin senza scheda in docs/plugins. */
  details?: string;
}

export interface PluginExample {
  title: string;
  description?: string;
  config?: Record<string, unknown>;
  /** Workflow tipico, come nomi di plugin nell'ordine. */
  chain?: string[];
}

// GET /api/plugins/:id/docs: la scheda incorporata vince su manifest.details.
export interface PluginDocs {
  markdown: string;
  source: "docs" | "manifest" | "none";
}

// Voce di GET /api/plugins (pluginhost.Entry). Trust, firma e rootfs oggi non
// fanno parte della risposta: sono opzionali e la console li mostra solo se
// il server li espone.
export interface Plugin {
  id: string;
  name: string;
  runtime: "so" | "subprocess" | string;
  manifest: Manifest;
  trust?: "trusted" | "untrusted" | string;
  signed?: boolean;
  rootfs?: string;
}

// model.InstalledPlugin: struct gorm senza tag json, quindi campi PascalCase.
export interface InstalledPlugin {
  ID: number;
  EntryID: string;
  Name: string;
  Version: string;
  Runtime: string;
  Trust: string;
  Signed: boolean;
  RootFS: string;
  SignerKeyID?: string;
  Checksum?: string;
}

export interface PluginOutput {
  data?: Record<string, unknown>;
  render?: unknown;
  items?: unknown[];
  items_port?: string;
}

export interface RepoInstallRequest {
  repo_url: string;
  tag?: string;
  branch?: string;
  sub_path?: string;
  rootfs?: string;
}

export interface UploadInstallRequest {
  file: File;
  runtime: "so" | "subprocess";
  trust: "trusted" | "untrusted";
  signature?: string;
  rootfs?: string;
}

/* ---------- capability dei plugin ---------- */

/** GET/PUT /api/plugins/:id/capabilities. */
export interface PluginCapabilities {
  entry_id: string;
  /** Quelle che il manifest chiede. */
  requested: string[];
  /** Quelle concesse dall'amministratore, valide per questo binario. */
  granted: string[];
  granted_by?: string;
  granted_at?: string;
  /** Subprocess con un rootfs: altrimenti reason dice perché no. */
  grantable: boolean;
  reason?: string;
  /** Le capability che l'host concede a un plugin. */
  allowed: string[];
}
