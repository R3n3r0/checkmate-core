import type { Port } from "@/api/types";

/** Uscita da cui parte il collegamento, quando la finestra si apre da lì. */
export interface ConnectFrom {
  port: Port;
  nodeName: string;
}
