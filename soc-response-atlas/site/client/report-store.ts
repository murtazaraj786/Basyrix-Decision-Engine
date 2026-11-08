import type { SavedReport } from "../../engine/report-bundle.ts";

// Saved reports live in this browser only (IndexedDB). Nothing is sent anywhere.
const DB = "basyrix-atlas-detections";
const STORE = "reports";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") return reject(new Error("IndexedDB is unavailable"));
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: "id" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("could not open storage"));
    req.onblocked = () => reject(new Error("storage is blocked by another tab"));
  });
}

async function run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = fn(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("storage error"));
    });
  } finally { db.close(); }
}

export const listReports = async (): Promise<SavedReport[]> =>
  (await run("readonly", (s) => s.getAll() as IDBRequest<SavedReport[]>)).sort((a, b) => b.savedAt.localeCompare(a.savedAt));
export const putReport = (r: SavedReport) => run("readwrite", (s) => s.put(r));
export const deleteReport = (id: string) => run("readwrite", (s) => s.delete(id));
