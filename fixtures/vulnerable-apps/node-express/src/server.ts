import { AddressInfo } from "node:net";
import { createApp } from "./app";

const hardened = process.env.FIXTURE_HARDENED === "1";
const requestedPort = Number.parseInt(process.env.PORT ?? "0", 10);
const app = createApp({ hardened });

const server = app.listen(Number.isNaN(requestedPort) ? 0 : requestedPort, "127.0.0.1", () => {
  const address = server.address() as AddressInfo;
  process.stdout.write(`LISTENING ${address.port}\n`);
});

const shutdown = (): void => {
  server.close(() => {
    process.exit(0);
  });
};

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
