import request from "supertest";
import { describe, expect, it } from "vitest";
import { app } from "../src/index.js";

describe("GET /health", () => {
  it("returns service health", async () => {
    const response = await request(app).get("/health");

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ service: "node-api", status: "ok" });
  });
});
