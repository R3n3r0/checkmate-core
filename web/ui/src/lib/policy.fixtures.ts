import type { PolicyRule } from "./policy";

export const rule: PolicyRule = {
  id: "db:3",
  db_id: 3,
  source: "db",
  read_only: false,
  name: "niente intrusivi dall'agente",
  description: "",
  team: "*",
  except_teams: ["red-team"],
  secrets: ["SHODAN_KEY"],
  effects: ["intrusive"],
  origins: ["agente"],
  include_shared: true,
  outcome: "nega",
  enabled: true,
};

export const scope: PolicyRule = {
  ...rule,
  id: "db:7",
  db_id: 7,
  name: "reti web",
  team: "web",
  except_teams: [],
  secrets: [],
  effects: [],
  origins: [],
  include_shared: false,
  outcome: "consenti",
  targets: ["*.esempio.it", "10.20.0.0/16", "app.esempio.it"],
};
