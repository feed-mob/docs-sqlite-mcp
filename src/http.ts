import { randomUUID } from "node:crypto";
import http, { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { authenticateRequest, handleAuthRoute, readBody } from "./auth.js";
import { getPage, searchDocs } from "./db.js";

const host = process.env.HOST ?? "0.0.0.0";
const port = Number(process.env.PORT ?? "3000");

const server = new McpServer({
  name: "scraped-docs-mcp",
  version: "0.1.0"
});

server.registerTool(
  "search_docs",
  {
    title: "Search docs",
    description: "Search the scraped markdown docs using SQLite FTS5.",
    inputSchema: {
      query: z.string().min(1),
      limit: z.number().int().min(1).max(50).default(10)
    }
  },
  async ({ query, limit }) => {
    const results = searchDocs(query, limit);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ results }, null, 2)
        }
      ]
    };
  }
);

server.registerTool(
  "get_page",
  {
    title: "Get page",
    description: "Return a full scraped doc page by path, title, or numeric ID.",
    inputSchema: {
      id: z.union([z.string().min(1), z.number().int().positive()])
    }
  },
  async ({ id }) => {
    const page = getPage(id);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ page }, null, 2)
        }
      ]
    };
  }
);

const transport = new StreamableHTTPServerTransport({
  sessionIdGenerator: () => randomUUID(),
  enableJsonResponse: true
});

await server.connect(transport);

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const httpServer = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/health") {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (await handleAuthRoute(req, res)) {
      return;
    }

    if (req.url === "/mcp") {
      const auth = authenticateRequest(req);
      if (!auth.ok) {
        res.writeHead(401, {
          "content-type": "application/json",
          "www-authenticate": "Bearer"
        });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const body = req.method === "POST" ? await readBody(req) : undefined;
      await transport.handleRequest(req, res, body);
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown error";
    sendJson(res, 500, { error: message });
  }
});

httpServer.listen(port, host, () => {
  console.log(`scraped-docs-mcp listening on ${host}:${port}`);
});
