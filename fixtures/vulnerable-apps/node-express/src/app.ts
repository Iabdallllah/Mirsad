import express, { Express, NextFunction, Request, Response } from "express";

interface CustomerRecord {
  id: number;
  name: string;
  tier: string;
}

interface InventoryRecord {
  id: number;
  section: string;
  sku: string;
  description: string;
}

interface AccountRecord {
  id: number;
  owner: string;
  plan: string;
}

interface ReceiptRecord {
  order_id: number;
  amount: number;
  currency: string;
}

const CUSTOMERS: readonly CustomerRecord[] = [
  { id: 1, name: "Acme Corp", tier: "enterprise" },
  { id: 2, name: "Globex LLC", tier: "starter" },
];

const INVENTORY: readonly InventoryRecord[] = [
  { id: 1, section: "hardware", sku: "HW-100", description: "Edge gateway module with hardware telemetry." },
  { id: 2, section: "hardware", sku: "HW-101", description: "Rack mount bracket and power controller." },
  { id: 3, section: "hardware", sku: "HW-102", description: "Industrial sensor interface unit." },
  { id: 4, section: "hardware", sku: "HW-103", description: "Compact gateway relay unit." },
];

const ACCOUNTS: Readonly<Record<string, AccountRecord>> = {
  "1": { id: 1, owner: "alice", plan: "pro" },
  "2": { id: 2, owner: "bob", plan: "team" },
};

const RECEIPTS: Readonly<Record<string, ReceiptRecord>> = {
  "1": { order_id: 1, amount: 149.0, currency: "USD" },
  "2": { order_id: 2, amount: 520.0, currency: "USD" },
};

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function evaluateUnsafeSectionPredicate(tag: string): InventoryRecord[] {
  // Simulates `SELECT ... FROM inventory WHERE section != '${tag}'`:
  // - baseline (`1`) and true (`' AND '1'='1`) return all matching inventory rows
  // - false (`' AND '1'='2`) returns empty array
  // - raw quote (`'`) simulates caught syntax error returning empty array
  if (tag === "' AND '1'='2") {
    return [];
  }
  if (tag.includes("'") && tag !== "' AND '1'='1") {
    return [];
  }
  return INVENTORY.filter((item) => item.section !== tag);
}

export function createApp({ hardened = false }: { hardened?: boolean } = {}): Express {
  const app = express();
  app.disable("x-powered-by");

  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains"
    );
    const originalSend = res.send.bind(res);
    res.send = (body?: unknown): Response => {
      const contentType = String(res.getHeader("Content-Type") || "");
      if (contentType.toLowerCase().includes("text/html")) {
        if (!res.getHeader("Content-Security-Policy")) {
          res.setHeader(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'"
          );
        }
        if (!res.getHeader("X-Frame-Options")) {
          res.setHeader("X-Frame-Options", "DENY");
        }
      }
      return originalSend(body);
    };
    next();
  });

  app.get("/", (_req: Request, res: Response) => {
    const links = hardened
      ? [
          '<a href="/api/v1/safe/customers?search=acme">Safe Customers</a>',
          '<a href="/web/safe/greeting?name=guest">Safe Greeting</a>',
          '<a href="/api/v1/safe/accounts/1">Safe Accounts</a>',
          '<a href="/api/v1/safe/receipts?order_id=1">Safe Receipts</a>',
          '<a href="/web/safe/cookie">Safe Cookie</a>',
        ]
      : [
          '<a href="/api/customers?search=acme">Customers</a>',
          '<a href="/api/v1/inventory?tag=hardware">Inventory</a>',
          '<a href="/web/profile?name=guest">Profile</a>',
          '<a href="/api/v1/accounts/1">Accounts</a>',
          '<a href="/api/v1/receipts?order_id=1">Receipts</a>',
          '<a href="/api/v1/me/tokens">Tokens</a>',
          '<a href="/files/">Files</a>',
          '<a href="/api/v1/safe/customers?search=acme">Safe Customers</a>',
          '<a href="/web/safe/greeting?name=guest">Safe Greeting</a>',
          '<a href="/api/v1/safe/accounts/1">Safe Accounts</a>',
          '<a href="/api/v1/safe/receipts?order_id=1">Safe Receipts</a>',
          '<a href="/web/safe/cookie">Safe Cookie</a>',
        ];
    res
      .type("html")
      .send(`<html><body><h1>Express Fixture</h1>${links.join("")}</body></html>`);
  });

  app.get("/openapi.json", (_req: Request, res: Response) => {
    const safePaths = {
      "/api/v1/safe/customers": {
        get: {
          parameters: [{ name: "search", in: "query" }],
          responses: { "200": { description: "ok" } },
        },
      },
      "/web/safe/greeting": {
        get: {
          parameters: [{ name: "name", in: "query" }],
          responses: { "200": { description: "ok" } },
        },
      },
      "/api/v1/safe/accounts/{id}": {
        get: {
          parameters: [{ name: "id", in: "path" }],
          responses: { "401": { description: "unauthorized" } },
        },
      },
      "/api/v1/safe/receipts": {
        get: {
          parameters: [{ name: "order_id", in: "query" }],
          responses: { "403": { description: "forbidden" } },
        },
      },
      "/web/safe/cookie": {
        get: {
          responses: { "200": { description: "ok" } },
        },
      },
    };

    const vulnPaths = hardened
      ? {}
      : {
          "/api/customers": {
            get: {
              parameters: [{ name: "search", in: "query" }],
              responses: { "200": { description: "ok" } },
            },
          },
          "/api/v1/inventory": {
            get: {
              parameters: [{ name: "tag", in: "query" }],
              responses: { "200": { description: "ok" } },
            },
          },
          "/web/profile": {
            get: {
              parameters: [{ name: "name", in: "query" }],
              responses: { "200": { description: "ok" } },
            },
          },
          "/api/v1/accounts/{id}": {
            get: {
              parameters: [{ name: "id", in: "path" }],
              responses: { "200": { description: "ok" } },
            },
          },
          "/api/v1/receipts": {
            get: {
              parameters: [{ name: "order_id", in: "query" }],
              responses: { "200": { description: "ok" } },
            },
          },
          "/api/v1/me/tokens": {
            get: {
              responses: { "200": { description: "ok" } },
            },
          },
          "/files/": {
            get: {
              responses: { "200": { description: "ok" } },
            },
          },
        };

    res.json({
      openapi: "3.0.3",
      info: { title: "Mirsad Golden Express Fixture", version: "0.1.0" },
      paths: { ...safePaths, ...vulnPaths },
    });
  });

  // --- 5 Hardened Negative Control Endpoints ---

  app.get("/api/v1/safe/customers", (req: Request, res: Response) => {
    const search = String(req.query.search ?? "").toLowerCase();
    const matches = CUSTOMERS.filter((customer) =>
      customer.name.toLowerCase().includes(search)
    );
    res.json({ items: matches });
  });

  app.get("/web/safe/greeting", (req: Request, res: Response) => {
    const name = escapeHtml(String(req.query.name ?? "guest"));
    res.type("html").send(`<html><body><p>Hello ${name}</p></body></html>`);
  });

  app.get("/api/v1/safe/accounts/:id", (req: Request, res: Response) => {
    res.status(401).json({ error: "authentication required", id: req.params.id });
  });

  app.get("/api/v1/safe/receipts", (req: Request, res: Response) => {
    res.status(403).json({
      error: "forbidden",
      order_id: String(req.query.order_id ?? ""),
    });
  });

  app.get("/web/safe/cookie", (_req: Request, res: Response) => {
    res.cookie("express_sid", "safe-fixture-cookie", {
      path: "/",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
    });
    res.json({ status: "ok" });
  });

  if (hardened) {
    return app;
  }

  // --- 9 Planted OWASP Web & API Top 10 Vulnerabilities ---

  app.get("/api/customers", (req: Request, res: Response) => {
    const search = String(req.query.search ?? "");
    if (search.includes("'") || search.includes('"')) {
      res.status(500).json({
        error: `SequelizeDatabaseError: You have an error in your SQL syntax near '${search}'`,
      });
      return;
    }
    const matches = CUSTOMERS.filter((customer) =>
      customer.name.toLowerCase().includes(search.toLowerCase())
    );
    res.json({ items: matches });
  });

  app.get("/api/v1/inventory", (req: Request, res: Response) => {
    const tag = String(req.query.tag ?? "1");
    res.json({ items: evaluateUnsafeSectionPredicate(tag) });
  });

  app.get("/web/profile", (req: Request, res: Response) => {
    const name = String(req.query.name ?? "guest");
    res.type("html").send(`<html><body><h2>Profile: ${name}</h2></body></html>`);
  });

  app.get("/api/v1/accounts/:id", (req: Request, res: Response) => {
    const record = ACCOUNTS[String(req.params.id)];
    if (!record) {
      res.status(404).json({ error: "account not found" });
      return;
    }
    res.json(record);
  });

  app.get("/api/v1/receipts", (req: Request, res: Response) => {
    const orderId = String(req.query.order_id ?? "");
    if (!/^\d+$/.test(orderId)) {
      res.status(400).json({ error: "invalid order_id" });
      return;
    }
    const record = RECEIPTS[orderId];
    if (!record) {
      res.status(404).json({ error: "receipt not found" });
      return;
    }
    res.json(record);
  });

  app.get("/api/v1/me/tokens", (req: Request, res: Response) => {
    const origin = req.get("origin") || "*";
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.json({ scope: "read", active: true });
  });

  app.get("/.env", (_req: Request, res: Response) => {
    res
      .type("text/plain")
      .send(
        "APP_ENV=fixture\n" +
          "FIXTURE_PLACEHOLDER_SECRET=fixture-not-a-secret\n" +
          "FIXTURE_TOKEN_KEY=fixture-dummy-value\n"
      );
  });

  app.get("/actuator/env", (_req: Request, res: Response) => {
    res.json({
      propertySources: [
        { name: "fixtureConfig", properties: { mode: { value: "staging" } } },
      ],
    });
  });

  app.get("/files/", (_req: Request, res: Response) => {
    res
      .type("html")
      .send(
        "<html><head><title>Index of /files/</title></head>" +
          "<body><h1>Index of /files/</h1><ul><li>readme.txt</li></ul></body></html>"
      );
  });

  return app;
}
