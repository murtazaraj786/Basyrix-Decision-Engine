import express from "express";

export const app = express();

app.get("/health", (_req, res) => {
  res.json({ service: "node-api", status: "ok" });
});

const port = Number(process.env.PORT ?? 8000);

if (process.env.NODE_ENV !== "test") {
  app.listen(port, () => {
    console.log(`node-api listening on port ${port}`);
  });
}
