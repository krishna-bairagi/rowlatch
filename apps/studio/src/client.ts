import type { ProposalRecord, SchemaCatalog, SignedChangeReceipt } from "@rowlatch/core";

export type SchemaResponse = {
  schema: SchemaCatalog;
  publicKeyHex: string;
  keyFingerprint: string;
};
export type StudioData = SchemaResponse & {
  proposals: ProposalRecord[];
  receipts: SignedChangeReceipt[];
};
export class Unauthorized extends Error {}

export class StudioClient {
  private readonly controller = new AbortController();
  private readonly headers: Headers;

  constructor(
    token: string,
    private readonly send: (path: string, init: RequestInit) => Promise<Response> = (path, init) => fetch(path, init),
  ) {
    this.headers = new Headers({ Authorization: "Bearer " + token });
  }

  close() {
    this.controller.abort();
  }

  private async request(path: string, body?: object) {
    const headers = new Headers(this.headers);
    if (body) headers.set("Content-Type", "application/json");
    const response = await this.send("/api/" + path, {
      method: body ? "POST" : "GET",
      body: body ? JSON.stringify(body) : undefined,
      headers, signal: this.controller.signal, cache: "no-store",
      mode: "same-origin", redirect: "error", credentials: "omit",
    });
    if (response.status === 401) throw new Unauthorized("Token rejected. Enter the current Studio bearer token.");
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.abortedReason ?? payload.error ?? `Studio returned HTTP ${response.status}.`);
    }
    return response;
  }

  async json<T>(path: string, body?: object): Promise<T> {
    const response = await this.request(path, body);
    return response.json();
  }

  async load(): Promise<StudioData> {
    const [schema, queue, ledger] = await Promise.all([
      this.json<SchemaResponse>("schema"),
      this.json<Pick<StudioData, "proposals">>("proposals"),
      this.json<Pick<StudioData, "receipts">>("receipts"),
    ]);
    return { ...schema, ...queue, ...ledger };
  }

  // EventSource cannot attach the bearer header. Read the same SSE stream with
  // fetch so no credential has to be put back into a URL.
  async listen(connected: () => void, changed: () => void) {
    const response = await this.request("events");
    if (!response.body || !response.headers.get("Content-Type")?.startsWith("text/event-stream")) {
      throw new Error("Missing Studio event stream.");
    }
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = "";
    let live = false;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += value;
        let end: number;
        while ((end = buffer.indexOf("\n\n")) !== -1) {
          const event = buffer.slice(0, end);
          buffer = buffer.slice(end + 2);
          if (!live && event.startsWith("event: connected\n")) {
            live = true;
            connected();
          } else if (event.includes("data:")) changed();
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}
