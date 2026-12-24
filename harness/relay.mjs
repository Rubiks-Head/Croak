import { CGTServer } from "../browser/relay/server.ts";

const port = Number(process.env.CGT_PORT ?? 9100);
const relay = new CGTServer();
const endpoint = await relay.listen(port, "127.0.0.1");
console.log(`CGT/1 relay listening on ${endpoint}`);
process.on("SIGINT", async () => { await relay.close(); process.exit(0); });
process.on("SIGTERM", async () => { await relay.close(); process.exit(0); });
