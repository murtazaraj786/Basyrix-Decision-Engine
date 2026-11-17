import assert from "node:assert/strict";
import test from "node:test";
import { loadWorkerArtifact } from "../scripts/worker-artifact.mjs";

const developmentPreviewMeta =
  /<meta(?=[^>]*\bname=["']codex-preview["'])(?=[^>]*\bcontent=["']development["'])[^>]*>/i;

test("renders development preview metadata", async () => {
  const worker = await loadWorkerArtifact();
  try {
  const response = await worker.dispatchFetch("http://localhost/", {
    headers: { accept: "text/html" },
  });
  assert.equal(response.status, 200);
  assert.match(
    response.headers.get("content-type") ?? "",
    /^text\/html\b/i,
  );
  assert.match(await response.text(), developmentPreviewMeta);
  } finally { await worker.dispose(); }
});

test('public product and community routes render honest entry points', async () => {
 const worker=await loadWorkerArtifact();
 try{
  for(const [path,label] of [['/marketplace','Your security stack.'],['/community','Build something useful.'],['/atlas','From a threat report'],['/secops','Investigate the signal.'],['/shield','Protect the device.'],['/marketplace/okta','Okta']]){
   const response=await worker.dispatchFetch(`http://localhost${path}`,{headers:{accept:'text/html'}});assert.equal(response.status,200,path);const html=await response.text();assert.ok(html.includes(label),`${path} renders its heading`);assert.ok(html.includes('Open workspace'),path);
  }
 }finally{await worker.dispose();}
});
