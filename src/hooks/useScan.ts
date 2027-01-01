import { useCallback, useEffect, useRef, useState } from "react";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { api, errorMessage, onScanComplete, onScanError, onScanProgress } from "../lib/api";
import type { ScanProgress, ScanRequest, ScanResult } from "../lib/types";

export type ScanPhase = "idle" | "running" | "done" | "error";

/** Drives one scan: starts it in Rust, listens to real progress events and collects the result. */
export function useScan(onFinished?: (result: ScanResult) => void) {
  const [phase, setPhase] = useState<ScanPhase>("idle");
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const scanIdRef = useRef<string | null>(null);
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  useEffect(() => {
    let alive = true;
    const unlisteners: UnlistenFn[] = [];
    (async () => {
      const a = await onScanProgress((p) => {
        if (!alive) return;
        if (scanIdRef.current && p.scanId !== scanIdRef.current) return;
        scanIdRef.current = p.scanId;
        setProgress(p);
      });
      const b = await onScanComplete((r) => {
        if (!alive) return;
        if (scanIdRef.current && r.id !== scanIdRef.current) return;
        setResult(r);
        setPhase("done");
        setProgress(null);
        scanIdRef.current = null;
        onFinishedRef.current?.(r);
      });
      const c = await onScanError((msg) => {
        if (!alive) return;
        setError(msg);
        setPhase("error");
        scanIdRef.current = null;
      });
      unlisteners.push(a, b, c);
    })();
    return () => {
      alive = false;
      for (const un of unlisteners) un();
    };
  }, []);

  const start = useCallback(async (request: ScanRequest) => {
    setError("");
    setResult(null);
    setProgress(null);
    scanIdRef.current = null;
    setPhase("running");
    try {
      const id = await api.startScan(request);
      scanIdRef.current = id;
    } catch (e) {
      setError(errorMessage(e));
      setPhase("error");
    }
  }, []);

  const cancel = useCallback(async () => {
    try {
      await api.cancelScan();
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  const reset = useCallback(() => {
    setPhase("idle");
    setProgress(null);
    setResult(null);
    setError("");
    setProgress(null);
  }, []);

  return { phase, progress, result, error, start, cancel, reset };
}
