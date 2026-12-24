const croakEndpoint = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/dynamo/c`;
const dynamoHTTPRelay = `${location.origin}/dynamo/r`;

let croakPromise = null;

function getCroak() {
  croakPromise ??= import("/croak.wasm.js")
    .then(async ({ Croak }) => {
      const croak = new Croak({ endpoint: croakEndpoint });
      await croak.init();
      return croak;
    })
    .catch((error) => {
      croakPromise = null;
      throw error;
    });
  return croakPromise;
}

const encodeHeaders = (list) => encodeURIComponent(JSON.stringify(list));

async function relayHttp(url, init) {
  const keyed = init.keyed ?? [];
  const loose = init.loose ?? [];
  const response = await fetch(`${dynamoHTTPRelay}?u=${encodeURIComponent(url)}`, {
    method: init.method,
    headers: { "x-dy": encodeHeaders(keyed), "x-dy-n": encodeHeaders(loose) },
    body: init.body,
    cache: init.cache || "default",
    signal: init.signal,
    redirect: "manual",
    credentials: "omit",
    mode: "same-origin",
  });
  const error = response.headers.get("x-dy-error");
  if (error !== null) throw new Error(error);
  const raw = response.headers.get("x-dy-h");
  let headers = [];
  if (raw !== null) {
    try {
      headers = JSON.parse(decodeURIComponent(raw));
    } catch {}
  } else {
    for (const [name, value] of response.headers) {
      if (!name.startsWith("x-dy")) headers.push([name, value]);
    }
  }
  const statusText = response.headers.get("x-dy-st");
  return {
    status: Number(response.headers.get("x-dy-status")) || response.status,
    statusText: statusText !== null ? decodeURIComponent(statusText) : response.statusText,
    headers,
    body: response.body,
    arrayBuffer: () => response.arrayBuffer(),
  };
}

self.dynamoTransport = {
  async request(url, init) {
    const remote = new URL(url);
    if (remote.protocol !== "https:") return relayHttp(url, init);
    const croak = await getCroak();
    const headers = [...(init.keyed ?? []), ...(init.loose ?? [])]
      .filter(([name]) => name.toLowerCase() !== "accept-encoding");
    const response = await croak.request(remote, init.method, init.body ?? null, headers, init.signal);
    return {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
      body: response.body,
      arrayBuffer: () => new Response(response.body).arrayBuffer(),
    };
  },
};
