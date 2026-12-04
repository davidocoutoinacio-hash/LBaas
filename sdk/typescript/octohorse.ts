// TypeScript SDK of the OctoHorse management API. Needs only fetch.
export class OctoHorseError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(`${status} ${message}`);
    this.status = status;
  }
}

export interface Node { id: string; name: string; cluster: string; online: boolean; inSync: boolean }
export type Period = "15m" | "1h" | "24h" | "7d";

export class Client {
  private url: string;
  private key: string;
  private org?: string;

  constructor(url: string, key: string, org?: string) {
    if (!url.startsWith("https://")) throw new Error("the management API requires https");
    this.url = url.replace(/\/$/, "");
    this.key = key;
    this.org = org;
  }

  async request<T>(method: string, path: string, query: Record<string, string> = {}, body?: unknown): Promise<T> {
    const params = new URLSearchParams(query);
    if (this.org) params.set("org", this.org);
    const res = await fetch(`${this.url}/api/v1${path}${params.size ? "?" + params : ""}`, {
      method,
      headers: { Authorization: `Bearer ${this.key}` },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const text = await res.text();
    if (!res.ok) {
      let message = res.statusText;
      try { message = JSON.parse(text).error ?? message; } catch { /* not JSON */ }
      throw new OctoHorseError(res.status, message);
    }
    return (text ? JSON.parse(text) : undefined) as T;
  }

  private cluster(name: string) { return `/clusters/${encodeURIComponent(name)}`; }

  /** Stores a YAML or JSON configuration and returns its revision. */
  async apply(cluster: string, document: string): Promise<string> {
    return (await this.request<{ revision: string }>("PUT", `${this.cluster(cluster)}/config`, {}, document)).revision;
  }
  rollback(cluster: string, revision: string) { return this.request("POST", `${this.cluster(cluster)}/rollback`, {}, { revision }); }
  async joinToken(cluster: string): Promise<string> {
    return (await this.request<{ token: string }>("POST", `${this.cluster(cluster)}/tokens`, {}, {})).token;
  }
  nodes() { return this.request<Node[]>("GET", "/nodes"); }
  alerts() { return this.request<{ active: unknown[]; resolved: unknown[] }>("GET", "/alerts"); }
  analytics(range: Period = "1h", cluster?: string) {
    return this.request<Record<string, unknown>>("GET", "/analytics", cluster ? { range, cluster } : { range });
  }
}
