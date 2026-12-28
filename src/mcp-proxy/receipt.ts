/** Wire format shared with the Platform receiver. No Node dependencies. */
export interface ProxyCounts {
  toolSha256: string;
  forwarded: number;
  forwardedAt: number;
  refusedAt: number;
  refused: number;
  otherBlocked: number;
}

export interface ProxyReceipt {
  scanId: string;
  connectionId: string;
  publicKey: string;
  policySha256: string;
  session: string;
  sequence: number;
  sentAt: number;
  counts: ProxyCounts[];
}

export const MAX_RECEIPT_TOOLS = 16;
export const CONNECTION_ID = /^[a-f0-9]{32}$/;
export const REPORT_ID = /^[a-zA-Z0-9_:-]{1,128}$/;

export function toolBinding(scanId: string, tool: string): string {
  return JSON.stringify(["zeroleaks.shield.tool.v1", scanId, tool]);
}

/** A fixed field order, independent of JSON object key order on the wire. */
export function receiptMessage(receipt: ProxyReceipt): string {
  return JSON.stringify([
    "zeroleaks.shield.receipt.v1",
    receipt.scanId,
    receipt.connectionId,
    receipt.publicKey,
    receipt.policySha256,
    receipt.session,
    receipt.sequence,
    receipt.sentAt,
    receipt.counts.map((row) => [
      row.toolSha256,
      row.forwarded,
      row.refused,
      row.otherBlocked,
      row.forwardedAt,
      row.refusedAt,
    ]),
  ]);
}
