const API_PREFIX = "/api";

async function request(path, options = {}) {
  const res = await fetch(API_PREFIX + path, {
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
    ...options,
  });

  const ct = res.headers.get("content-type") || "";
  const isJson = ct.includes("application/json");
  const payload = isJson ? await res.json().catch(() => null) : await res.text();

  if (!res.ok) {
    const msg =
      (payload && typeof payload === "object" && payload.error) ||
      (typeof payload === "string" && payload) ||
      `HTTP ${res.status} ${res.statusText}`;
    const err = new Error(msg);
    err.status = res.status;
    err.payload = payload;
    throw err;
  }
  return payload;
}

export const api = {
  getStatus: () => request("/status"),
  getLive: () => request("/live"),
  getHistory: () => request("/history"),
  getRules: () => request("/rules"),
  postRules: (rules, { persist = false } = {}) =>
    request(`/rules${persist ? "?persist=true" : ""}`, {
      method: "POST",
      body: JSON.stringify(rules),
    }),
  getMetrics: () => request("/metrics"),
  postLogrotate: () => request("/logrotate", { method: "POST" }),
  getConfig: () => request("/config"),
  validateConfig: (payload) =>
    request("/config/validate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  putConfig: (payload) =>
    request("/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  reloadConfig: () => request("/config/reload", { method: "POST" }),
  testScript: (payload) =>
    request("/scripts/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
