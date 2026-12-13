"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  BotIcon,
  CableIcon,
  CameraIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  CircleIcon,
  CopyIcon,
  DownloadIcon,
  HandIcon,
  KeyboardIcon,
  Loader2Icon,
  NetworkIcon,
  PlayIcon,
  PowerIcon,
  SendHorizonalIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  SquareIcon,
  TimerIcon,
  TriangleIcon,
  UndoIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";
import { MOCK } from "@/lib/mock/enabled";
import { cn, copyText } from "@/lib/utils";

import {
  controlDevice,
  fetchCACertText,
  isMissingRouteError,
  openDeviceStream,
  type PushCACertResult,
  pushCACertToDevice,
  savePemFile,
  sendDeviceInput,
  setDeviceProxy,
} from "./api";
import type {
  DeviceControlAction,
  DeviceControlState,
  DeviceInputEvent,
  DeviceStreamEvent,
  RevlabDevice,
} from "./types";

// Live emulator / phone mirror, modelled on the shared browser page
// (app/(main)/function/browser/page.tsx): frames arrive over SSE, the operator
// can take control away from the agent to solve a CAPTCHA / OTP / slider, and hand
// it back so the agent continues on the same device session. Coordinates are sent
// in device pixels (adb input semantics), not fractions, because the host daemon
// forwards them verbatim to `adb shell input` / WDA.

const DEFAULT_PROXY_ADDR = ":8788";
const DEFAULT_LEASE_SECONDS = 300;
// Fallback when an older server omits remote_path from the push-ca response.
const ANDROID_CA_REMOTE_PATH = "/sdcard/Download/artex-mitmproxy-ca.crt";
// The host daemon sets the device proxy to 127.0.0.1:8788 only after `adb reverse
// tcp:8788 tcp:8788` succeeded, so seeing this address means the tunnel is up.
const ADB_REVERSE_PROXY_RE = /^(127\.0\.0\.1|localhost):8788$/;
// A pointer that moves less than this many CSS pixels is a tap, not a swipe.
const TAP_SLOP_PX = 8;
// Holding still longer than this becomes a long press (swipe with zero distance).
const LONG_PRESS_MS = 500;
// Typed characters are coalesced so one `adb input text` carries a whole word.
const TEXT_FLUSH_MS = 120;

// Upper bound on the device frame width; the viewport-height cap usually wins first.
const FRAME_CAP_PX = {
  portrait: { compact: 300, full: 380 },
  landscape: { compact: 560, full: 860 },
} as const;

type FrameState = { data: string; mime: string; width?: number; height?: number };

interface DeviceScreenProps {
  hostId: string;
  deviceId: string;
  device?: RevlabDevice;
  /** Proxy address reported by /revlab/status, shown when the device has not reported its own. */
  proxyAddr?: string;
  /** Tighter chrome for embedding in the task detail tab. */
  compact?: boolean;
  className?: string;
  onStatusChange?: (status: DeviceControlState) => void;
}

function initialStatus(device?: RevlabDevice): DeviceControlState {
  return (
    device?.control ?? {
      holder: "idle",
      operator: false,
      width: device?.width ?? 1080,
      height: device?.height ?? 1920,
      running: device?.online ?? false,
      proxy_enabled: device?.proxy_enabled,
    }
  );
}

// locked_until arrives either as ISO-8601 or unix seconds (Go time.Unix()); a
// bare number below 1e12 cannot be milliseconds for any date after 2001.
function parseDeadline(v: string | number | undefined): number | null {
  if (v === undefined || v === "") return null;
  if (typeof v === "number") return v < 1e12 ? v * 1000 : v;
  if (/^\d+$/.test(v)) {
    const n = Number(v);
    return n < 1e12 ? n * 1000 : n;
  }
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? null : ms;
}

function formatCountdown(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function classifyDeviceError(raw: string): { heading: string; hint?: string } {
  const s = raw.toLowerCase();
  if (
    s.includes("lease_conflict") ||
    s.includes("lease conflict") ||
    s.includes("locked by") ||
    s.includes("already controlled") ||
    s.includes("already held") ||
    /\b409\b/.test(s)
  ) {
    return {
      heading: t("Device control lease conflict"),
      hint: t("Another operator or agent holds control. Wait for the lease to expire or retry taking over."),
    };
  }
  if (
    s.includes("permission_denied") ||
    s.includes("permission denied") ||
    s.includes("unauthorized") ||
    s.includes("forbidden") ||
    /\b401\b|\b403\b/.test(s)
  ) {
    return {
      heading: t("Device permission denied"),
      hint: t("Accept the USB debugging prompt on the device or check operator authorization."),
    };
  }
  if (s.includes("timeout") || s.includes("timed out") || s.includes("deadline exceeded") || /\b504\b/.test(s)) {
    return {
      heading: t("Device operation timed out"),
      hint: t("The host or device did not respond in time. Retry or verify emulator responsiveness."),
    };
  }
  if (
    s.includes("offline") ||
    s.includes("not connected") ||
    s.includes("no devices") ||
    s.includes("not found") ||
    s.includes("unreachable") ||
    s.includes("connection refused") ||
    s.includes("econnrefused") ||
    /\b502\b|\b503\b/.test(s)
  ) {
    return {
      heading: t("Device is offline or unreachable"),
      hint: t("Check the ADB/USB connection and verify revlab-hostd is online."),
    };
  }
  if (s.includes("scrcpy") || s.includes("screencap") || s.includes("stream") || s.includes("frame")) {
    return {
      heading: t("Live screen stream error"),
      hint: t("Verify scrcpy / adb screencap availability on the host and restart the mirror."),
    };
  }
  if (s.includes("proxy") || s.includes("adb reverse")) {
    return {
      heading: t("Device proxy configuration failed"),
    };
  }
  return {
    heading: t("Device operation failed"),
  };
}

function caLoadErrorText(e: unknown): string {
  if (e instanceof ApiError && e.status === 404) {
    return t(
      "The recording proxy has not generated its CA yet. Route a device through the proxy once (or start mitmproxy), then retry.",
    );
  }
  return errText(e);
}

interface CACertDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  hostId: string;
  deviceId: string;
  deviceName: string;
  canPush: boolean;
}

// Replaces the old silent <a download>: macOS Tauri (WKWebView) drops blob downloads
// without any error, so the toolbar button looked dead. Every path here ends in a toast,
// and push/copy work even where downloads are blocked.
function CACertDialog({ open, onOpenChange, hostId, deviceId, deviceName, canPush }: CACertDialogProps) {
  const [pem, setPem] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [pushing, setPushing] = React.useState(false);
  const [pushed, setPushed] = React.useState<PushCACertResult | null>(null);
  const [showPem, setShowPem] = React.useState(false);
  // Drops responses from an earlier open when the dialog is reopened quickly.
  const loadSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const seq = ++loadSeq.current;
    setLoading(true);
    setLoadError(null);
    try {
      const text = await fetchCACertText();
      if (seq !== loadSeq.current) return;
      if (!text.includes("BEGIN CERTIFICATE")) {
        setPem(null);
        setLoadError(t("The server returned something that is not a PEM certificate."));
        return;
      }
      setPem(text);
    } catch (e) {
      if (seq !== loadSeq.current) return;
      setPem(null);
      setLoadError(caLoadErrorText(e));
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, []);

  // Refetch on every open: the CA may have been generated since the last look.
  React.useEffect(() => {
    if (!open) return;
    if (MOCK) {
      setLoadError(t("The CA certificate needs the ARTEX backend."));
      return;
    }
    void load();
  }, [open, load]);

  // A push result belongs to one device; never show it for another.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset is keyed on the device identity only.
  React.useEffect(() => {
    setPushed(null);
  }, [hostId, deviceId]);

  const push = async () => {
    setPushing(true);
    try {
      const res = await pushCACertToDevice(deviceId, hostId || undefined);
      setPushed(res);
      toast.success(t("CA pushed to {device}", { device: deviceName }), {
        description: res.remote_path || ANDROID_CA_REMOTE_PATH,
      });
    } catch (e) {
      const msg = isMissingRouteError(e)
        ? t("This ARTEX server does not support pushing the CA yet. Update the server, or copy/download the PEM.")
        : errText(e);
      toast.error(t("Push to device failed"), { description: msg });
    } finally {
      setPushing(false);
    }
  };

  const copy = async () => {
    if (!pem) return;
    if (await copyText(pem)) {
      toast.success(t("PEM certificate copied to the clipboard"));
    } else {
      setShowPem(true);
      toast.error(t("Clipboard access was blocked"), {
        description: t("Select the PEM preview below and copy it manually."),
      });
    }
  };

  const download = () => {
    if (!pem) return;
    try {
      savePemFile(pem);
      toast.info(t("Download started: artex-mitmproxy-ca-cert.pem"), {
        description: t("If the desktop app blocks the download, use one-tap push or copy the PEM instead."),
      });
    } catch (e) {
      toast.error(t("Download failed"), { description: errText(e) });
    }
  };

  const remotePath = pushed?.remote_path || ANDROID_CA_REMOTE_PATH;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="text-primary size-4" />
            {t("Recording proxy CA certificate")}
          </DialogTitle>
          <DialogDescription>
            {t(
              "HTTPS capture requires installing and trusting this CA on the device. If the app uses certificate pinning (SSL pinning) or a custom non-HTTP/TCP protocol, the HTTP proxy cannot decrypt it directly; combine it with dynamic tracing.",
            )}
          </DialogDescription>
        </DialogHeader>

        {loading && (
          <div className="text-muted-foreground flex items-center gap-2 text-xs">
            <Loader2Icon className="size-3.5 animate-spin" />
            {t("Loading the CA certificate…")}
          </div>
        )}
        {loadError && !loading && (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400">
            <span className="min-w-0 flex-1">{loadError}</span>
            {!MOCK && (
              <Button size="sm" variant="outline" className="h-7" onClick={() => void load()}>
                {t("Retry")}
              </Button>
            )}
          </div>
        )}

        <div className="grid gap-2 sm:grid-cols-3">
          <Button
            size="sm"
            disabled={!canPush || pushing || MOCK}
            title={canPush ? undefined : t("One-tap push only works for Android devices")}
            onClick={() => void push()}
          >
            {pushing ? <Loader2Icon className="size-3.5 animate-spin" /> : <SmartphoneIcon className="size-3.5" />}
            {t("Push to device")}
          </Button>
          <Button size="sm" variant="outline" disabled={!pem} onClick={() => void copy()}>
            <CopyIcon className="size-3.5" />
            {t("Copy PEM")}
          </Button>
          <Button size="sm" variant="outline" disabled={!pem} onClick={download}>
            <DownloadIcon className="size-3.5" />
            {t("Download .pem")}
          </Button>
        </div>

        {canPush ? (
          <div
            className={cn(
              "flex flex-col gap-2 rounded-lg border px-3 py-2.5 text-xs",
              pushed && "border-emerald-500/50 bg-emerald-500/5",
            )}
          >
            {pushed && (
              <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-300">
                <CheckCircle2Icon className="size-3.5" />
                {t("Pushed to the device")}
                {pushed.bytes ? <span className="text-muted-foreground font-normal">· {pushed.bytes} B</span> : null}
              </div>
            )}
            <div className="flex flex-col gap-1">
              <span className="text-muted-foreground">{t("Path on device")}</span>
              <code
                className={cn(
                  "rounded px-2 py-1 font-mono break-all",
                  pushed ? "bg-emerald-500/15 text-emerald-800 dark:text-emerald-200" : "bg-muted",
                )}
              >
                {remotePath}
              </code>
              {pushed?.sha256 && (
                <span className="text-muted-foreground font-mono text-[10px] break-all">SHA-256 {pushed.sha256}</span>
              )}
            </div>
            <ol className="list-decimal space-y-0.5 pl-4">
              <li>{t("Push the certificate with the button above (or copy it onto the device yourself).")}</li>
              <li>
                {t(
                  "On the device open Settings → Security → Encryption & credentials → Install a certificate → CA certificate.",
                )}
              </li>
              <li>{t("Pick artex-mitmproxy-ca.crt in the Download folder and confirm.")}</li>
            </ol>
            <p className="text-muted-foreground">
              {t(
                'Menu names vary by vendor; search Settings for "certificate". Apps targeting Android 7+ only trust user CAs when their network security config allows it; otherwise install it as a system CA (root) or hook the trust check.',
              )}
            </p>
          </div>
        ) : (
          <p className="text-muted-foreground rounded-lg border px-3 py-2.5 text-xs">
            {t(
              "One-tap push only works for Android devices. On iOS, transfer the PEM to the device, install the profile in Settings → General → VPN & Device Management, then enable full trust under About → Certificate Trust Settings.",
            )}
          </p>
        )}

        {pem && (
          <div className="flex flex-col gap-1.5">
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground flex items-center gap-1 self-start text-xs"
              aria-expanded={showPem}
              onClick={() => setShowPem((v) => !v)}
            >
              <ChevronDownIcon className={cn("size-3.5 transition-transform", !showPem && "-rotate-90")} />
              {showPem ? t("Hide PEM") : t("Show PEM")}
            </button>
            {showPem && (
              <pre className="bg-muted max-h-40 overflow-auto rounded-md p-2 font-mono text-[10px] leading-snug select-all">
                {pem}
              </pre>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

export function DeviceScreen({
  hostId,
  deviceId,
  device,
  proxyAddr,
  compact = false,
  className,
  onStatusChange,
}: DeviceScreenProps) {
  const [status, setStatus] = React.useState<DeviceControlState>(() => initialStatus(device));
  const [frame, setFrame] = React.useState<FrameState | null>(null);
  const [connected, setConnected] = React.useState(false);
  const [busy, setBusy] = React.useState<DeviceControlAction | "proxy" | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [caOpen, setCaOpen] = React.useState(false);
  const [text, setText] = React.useState("");
  const [fps, setFps] = React.useState(0);
  const [now, setNow] = React.useState(() => Date.now());
  // When the server reports only lease_seconds, the deadline is anchored at receipt time.
  const [leaseDeadline, setLeaseDeadline] = React.useState<number | null>(null);
  const [gesture, setGesture] = React.useState<{ x1: number; y1: number; x2: number; y2: number } | null>(null);

  const viewRef = React.useRef<HTMLDivElement>(null);
  const imgRef = React.useRef<HTMLImageElement>(null);
  // Pixel size of the last decoded frame. The only source that is always right about
  // orientation: hosts often report the portrait panel size while a MuMu / tablet
  // instance streams landscape, and nothing is re-reported when the device rotates.
  const [natural, setNatural] = React.useState<{ w: number; h: number } | null>(null);
  const frameCount = React.useRef(0);
  const pointerStart = React.useRef<{ x: number; y: number; cx: number; cy: number; at: number; id: number } | null>(
    null,
  );
  const textBuffer = React.useRef("");
  const textTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const statusRef = React.useRef(status);
  statusRef.current = status;
  const onStatusChangeRef = React.useRef(onStatusChange);
  onStatusChangeRef.current = onStatusChange;

  const applyStatus = React.useCallback((next: DeviceControlState) => {
    setStatus((prev) => ({ ...prev, ...next }));
    if (next.lease_seconds && !next.locked_until && next.operator) {
      setLeaseDeadline(Date.now() + next.lease_seconds * 1000);
    } else if (!next.operator) {
      setLeaseDeadline(null);
    }
    onStatusChangeRef.current?.(next);
  }, []);

  // Live view. Server may send unnamed `message` events carrying {type,...}, or
  // named `status` / `frame` events; both shapes are accepted.
  React.useEffect(() => {
    if (MOCK || !deviceId) return;
    setFrame(null);
    setConnected(false);
    const es = openDeviceStream(hostId, deviceId);
    const handle = (raw: string, named?: string) => {
      let ev: DeviceStreamEvent;
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        ev = (named && !parsed.type ? { type: named, ...parsed } : parsed) as DeviceStreamEvent;
        if (named === "status" && !("status" in parsed)) {
          ev = { type: "status", status: parsed as unknown as DeviceControlState };
        }
      } catch {
        return; // A malformed event must not tear down the stream.
      }
      switch (ev.type) {
        case "status":
          applyStatus(ev.status);
          break;
        case "frame":
          frameCount.current += 1;
          setFrame({ data: ev.data, mime: ev.mime ?? "image/jpeg", width: ev.width, height: ev.height });
          break;
        case "error":
          setError(ev.message);
          break;
        default:
          break;
      }
    };
    es.onopen = () => {
      setConnected(true);
      setError(null);
    };
    es.onerror = () => setConnected(false); // SSEStream reconnects by itself.
    es.onmessage = (e) => handle(e.data);
    const onNamed = (e: Event) => {
      if (e instanceof MessageEvent) handle(e.data as string, e.type);
    };
    es.addEventListener("status", onNamed);
    es.addEventListener("frame", onNamed);
    return () => {
      es.removeEventListener("status", onNamed);
      es.removeEventListener("frame", onNamed);
      es.close();
    };
  }, [hostId, deviceId, applyStatus]);

  // Frame-rate readout and countdown share one 1s tick.
  React.useEffect(() => {
    const id = setInterval(() => {
      setFps(frameCount.current);
      frameCount.current = 0;
      setNow(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, []);

  React.useEffect(
    () => () => {
      if (textTimer.current) clearTimeout(textTimer.current);
    },
    [],
  );

  const reportedW = frame?.width || status.width || device?.width || 0;
  const reportedH = frame?.height || status.height || device?.height || 0;
  // Input coordinates are in device pixels, which can differ from the (possibly
  // downscaled) frame. Keep the reported resolution, but turn it to match the frame:
  // `input tap` uses the current display orientation, same as screencap.
  let devW = reportedW || natural?.w || 1080;
  let devH = reportedH || natural?.h || 1920;
  if (natural && natural.w > natural.h !== devW > devH && natural.w !== natural.h) {
    [devW, devH] = [devH, devW];
  }
  // The box follows the real frame so object-contain never has to letterbox.
  const aspect = natural ? natural.w / natural.h : devW / devH;
  const landscape = aspect > 1;
  const frameCapPx = FRAME_CAP_PX[landscape ? "landscape" : "portrait"][compact ? "compact" : "full"];
  const frameMaxVh = compact ? 60 : 72;

  const onFrameLoad = (e: React.SyntheticEvent<HTMLImageElement>) => {
    const { naturalWidth: w, naturalHeight: h } = e.currentTarget;
    if (!w || !h) return;
    setNatural((cur) => (cur && cur.w === w && cur.h === h ? cur : { w, h }));
  };

  let holder = status.holder;
  if (status.operator) holder = "operator";
  else if (holder === "operator") holder = status.agent ? "agent" : "idle";

  const deadline = status.operator ? (parseDeadline(status.locked_until) ?? leaseDeadline) : null;
  const remainingMs = deadline ? deadline - now : null;
  const leaseExpiring = remainingMs !== null && remainingMs < 30_000;
  const effectiveProxy = status.proxy_addr || proxyAddr || DEFAULT_PROXY_ADDR;

  const control = React.useCallback(
    async (action: DeviceControlAction, opts?: { leaseSeconds?: number; quiet?: boolean }) => {
      setBusy(action);
      if (!opts?.quiet) setError(null);
      try {
        const next = await controlDevice(hostId, deviceId, action, {
          leaseSeconds: action === "take" ? (opts?.leaseSeconds ?? DEFAULT_LEASE_SECONDS) : undefined,
        });
        if (next) applyStatus(next);
        return true;
      } catch (e) {
        setError(errText(e));
        return false;
      } finally {
        setBusy(null);
      }
    },
    [hostId, deviceId, applyStatus],
  );

  // Interacting with the view takes control first, like the shared browser:
  // otherwise operator taps would race the agent's own input on the same device.
  const ensureControl = React.useCallback(async () => {
    if (statusRef.current.operator) return true;
    return control("take", { quiet: true });
  }, [control]);

  const send = React.useCallback(
    async (event: DeviceInputEvent) => {
      if (!(await ensureControl())) return;
      try {
        await sendDeviceInput(hostId, deviceId, event);
      } catch (e) {
        setError(errText(e));
      }
    },
    [hostId, deviceId, ensureControl],
  );

  const flushText = React.useCallback(() => {
    textTimer.current = null;
    const chunk = textBuffer.current;
    textBuffer.current = "";
    if (chunk) void send({ kind: "text", text: chunk });
  }, [send]);

  const queueText = (chunk: string) => {
    textBuffer.current += chunk;
    if (textTimer.current) clearTimeout(textTimer.current);
    textTimer.current = setTimeout(flushText, TEXT_FLUSH_MS);
  };

  // Keys must not overtake text still sitting in the buffer (e.g. "abc" then Enter).
  const sendKey = (keycode: string) => {
    if (textTimer.current) {
      clearTimeout(textTimer.current);
      flushText();
    }
    void send({ kind: "key", keycode });
  };

  // Map a pointer to device pixels. The <img> is object-contain, so the picture can sit
  // inside its client rect with bars (rounding, a max-height clamp, a rotation the box
  // has not caught up with yet); locate the drawn picture from naturalWidth/Height first.
  // `strict` rejects presses that land on the bars instead of clamping them to an edge.
  // fx/fy are fractions of the <img> box, for drawing the gesture overlay.
  const toDevice = (clientX: number, clientY: number, strict = false) => {
    const img = imgRef.current;
    const r = img?.getBoundingClientRect();
    if (!img || !r || r.width === 0 || r.height === 0) return null;
    const nw = img.naturalWidth || devW;
    const nh = img.naturalHeight || devH;
    const scale = Math.min(r.width / nw, r.height / nh);
    const drawnW = nw * scale;
    const drawnH = nh * scale;
    const left = r.left + (r.width - drawnW) / 2;
    const top = r.top + (r.height - drawnH) / 2;
    const ux = (clientX - left) / drawnW;
    const uy = (clientY - top) / drawnH;
    if (strict && (ux < 0 || ux > 1 || uy < 0 || uy > 1)) return null;
    const cx = Math.min(1, Math.max(0, ux));
    const cy = Math.min(1, Math.max(0, uy));
    return {
      x: Math.min(devW - 1, Math.round(cx * devW)),
      y: Math.min(devH - 1, Math.round(cy * devH)),
      fx: (left - r.left + cx * drawnW) / r.width,
      fy: (top - r.top + cy * drawnH) / r.height,
    };
  };

  const onPointerDown = (e: React.PointerEvent<HTMLImageElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    viewRef.current?.focus();
    const p = toDevice(e.clientX, e.clientY, true);
    if (!p) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    pointerStart.current = { x: p.x, y: p.y, cx: e.clientX, cy: e.clientY, at: performance.now(), id: e.pointerId };
    setGesture({ x1: p.fx, y1: p.fy, x2: p.fx, y2: p.fy });
  };

  const onPointerMove = (e: React.PointerEvent<HTMLImageElement>) => {
    const start = pointerStart.current;
    if (!start || start.id !== e.pointerId) return;
    const p = toDevice(e.clientX, e.clientY);
    if (p) setGesture((g) => (g ? { ...g, x2: p.fx, y2: p.fy } : g));
  };

  const onPointerUp = (e: React.PointerEvent<HTMLImageElement>) => {
    const start = pointerStart.current;
    pointerStart.current = null;
    setGesture(null);
    if (!start || start.id !== e.pointerId) return;
    e.preventDefault();
    const end = toDevice(e.clientX, e.clientY);
    if (!end) return;
    const elapsed = Math.round(performance.now() - start.at);
    const moved = Math.hypot(e.clientX - start.cx, e.clientY - start.cy);
    if (moved < TAP_SLOP_PX) {
      if (elapsed >= LONG_PRESS_MS) {
        // adb has no long-press primitive; a zero-length swipe with a duration is the idiom.
        void send({ kind: "swipe", x1: start.x, y1: start.y, x2: start.x, y2: start.y, duration_ms: elapsed });
      } else {
        void send({ kind: "tap", x: start.x, y: start.y });
      }
      return;
    }
    void send({
      kind: "swipe",
      x1: start.x,
      y1: start.y,
      x2: end.x,
      y2: end.y,
      duration_ms: Math.min(2000, Math.max(80, elapsed)),
    });
  };

  const onPointerCancel = () => {
    pointerStart.current = null;
    setGesture(null);
  };

  // Mouse wheel scrolls the page the way a finger fling would.
  const lastWheel = React.useRef(0);
  const onWheel = (e: React.WheelEvent<HTMLImageElement>) => {
    const nowTs = performance.now();
    if (nowTs - lastWheel.current < 250) return;
    lastWheel.current = nowTs;
    const p = toDevice(e.clientX, e.clientY);
    if (!p) return;
    const dy = Math.round(Math.sign(e.deltaY) * devH * 0.25);
    const y2 = Math.min(devH - 1, Math.max(0, p.y - dy));
    void send({ kind: "swipe", x1: p.x, y1: p.y, x2: p.x, y2, duration_ms: 180 });
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && (e.key === "v" || e.key === "c")) return; // Leave clipboard shortcuts to the browser.
    if (mod || e.altKey) return;
    if (e.key.length === 1) {
      e.preventDefault();
      queueText(e.key);
      return;
    }
    const map: Record<string, string> = {
      Enter: "ENTER",
      Backspace: "DEL",
      Escape: "BACK",
      Tab: "TAB",
      ArrowUp: "DPAD_UP",
      ArrowDown: "DPAD_DOWN",
      ArrowLeft: "DPAD_LEFT",
      ArrowRight: "DPAD_RIGHT",
    };
    const keycode = map[e.key];
    if (keycode) {
      e.preventDefault();
      sendKey(keycode);
    }
  };

  const onPaste = (e: React.ClipboardEvent) => {
    const pasted = e.clipboardData.getData("text");
    if (pasted) {
      e.preventDefault();
      queueText(pasted);
    }
  };

  const submitText = (e: React.FormEvent) => {
    e.preventDefault();
    if (!text) return;
    void send({ kind: "text", text });
    setText("");
  };

  const toggleProxy = async () => {
    setBusy("proxy");
    setError(null);
    setNotice(null);
    try {
      const res = await setDeviceProxy(hostId, deviceId, !status.proxy_enabled);
      setStatus((prev) => ({
        ...prev,
        proxy_enabled: res.proxy_enabled,
        proxy_addr: res.proxy_addr ?? prev.proxy_addr,
      }));
      const caHint =
        res.proxy_enabled && res.ca_installed === false
          ? ` ${t("CA not installed on the device: open CA cert to push it to the device, then install it as a user/system CA.")}`
          : "";
      setNotice(
        (res.message ||
          (res.proxy_enabled
            ? t("Device traffic now goes through {addr}.", { addr: res.proxy_addr ?? effectiveProxy })
            : t("Device proxy cleared."))) + caHint,
      );
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(null);
    }
  };

  const saveScreenshot = () => {
    if (!frame) return;
    const ext = frame.mime.includes("png") ? "png" : "jpg";
    const a = document.createElement("a");
    a.href = `data:${frame.mime};base64,${frame.data}`;
    a.download = `${deviceId}-${new Date().toISOString().replace(/[:.]/g, "-")}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const canInteract = status.running && !!frame && !MOCK;
  const name = device?.name ?? deviceId;
  // Without device metadata (rare) let the server decide; it rejects non-adb devices itself.
  const canPushCA = device ? device.platform === "android" : true;
  const viaAdbReverse = !!status.proxy_enabled && ADB_REVERSE_PROXY_RE.test(effectiveProxy);

  let placeholder: React.ReactNode;
  if (MOCK) {
    placeholder = <span>{t("The live device view needs the ARTEX backend.")}</span>;
  } else if (status.running) {
    placeholder = (
      <span className="flex items-center gap-2">
        <Loader2Icon className="size-4 animate-spin" />
        {connected ? t("Waiting for the first frame…") : t("Connecting to the device stream…")}
      </span>
    );
  } else {
    placeholder = (
      <>
        <span>{t("The device mirror is stopped. Start it to watch the agent and take over when needed.")}</span>
        {status.error && (
          <span className="text-red-600 dark:text-red-400">{classifyDeviceError(status.error).heading}</span>
        )}
        <Button size="sm" disabled={busy !== null} onClick={() => void control("start")}>
          {busy === "start" ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
          {t("Start mirror")}
        </Button>
      </>
    );
  }

  const navKeys: Array<{ keycode: string; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { keycode: "BACK", label: t("Back"), icon: TriangleIcon },
    { keycode: "HOME", label: t("Home"), icon: CircleIcon },
    { keycode: "APP_SWITCH", label: t("Recents"), icon: SquareIcon },
  ];

  return (
    <div className={cn("flex flex-col gap-3", className)}>
      {/* Header: identity + control holder */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="bg-primary/10 text-primary flex size-8 shrink-0 items-center justify-center rounded-lg">
            <SmartphoneIcon className="size-4" />
          </span>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">{name}</div>
            <div className="text-muted-foreground truncate font-mono text-[11px]">
              {[device?.kind, device?.abi, device?.adb_addr, `${devW}×${devH}`].filter(Boolean).join(" · ")}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {holder === "operator" && (
            <Badge className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
              <HandIcon className="size-3" />
              {t("You have control")}
            </Badge>
          )}
          {holder === "agent" && (
            <Badge variant="secondary" className="gap-1">
              <BotIcon className="size-3" />
              {status.agent ? t("Agent driving: {agent}", { agent: status.agent }) : t("Agent driving")}
            </Badge>
          )}
          {holder === "idle" && status.running && <Badge variant="outline">{t("Idle")}</Badge>}
          {remainingMs !== null && (
            <Badge
              variant="outline"
              className={cn(
                "gap-1 font-mono tabular-nums",
                leaseExpiring && "border-red-500/50 text-red-600 dark:text-red-400",
              )}
              title={t("Control returns to the agent automatically when the lease ends")}
            >
              <TimerIcon className="size-3" />
              {formatCountdown(remainingMs)}
            </Badge>
          )}
          {status.running && !MOCK && (
            <Badge variant="outline" className="gap-1 font-mono tabular-nums">
              <span
                className={cn("size-1.5 rounded-full", connected ? "bg-emerald-500" : "animate-pulse bg-amber-500")}
              />
              {connected ? `${fps} fps` : t("Reconnecting…")}
            </Badge>
          )}
          {status.proxy_enabled && (
            <Badge className="gap-1 bg-sky-500/15 font-mono text-sky-700 dark:text-sky-300">
              <NetworkIcon className="size-3" />
              {effectiveProxy}
            </Badge>
          )}
        </div>
      </div>

      {/* Agent paused for a human: CAPTCHA, OTP, slider, biometric prompt… */}
      {status.reason && !status.operator && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-sm">
          <ShieldAlertIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <span className="min-w-0 flex-1">
            {t("The agent needs a human: {reason}. Its device actions wait until you hand control back.", {
              reason: status.reason,
            })}
          </span>
          <Button size="sm" className="h-7" disabled={busy !== null} onClick={() => void control("take")}>
            <HandIcon className="size-3.5" />
            {t("Take over")}
          </Button>
        </div>
      )}

      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2">
        {status.running &&
          (status.operator ? (
            <>
              <Button size="sm" className="h-8" disabled={busy !== null} onClick={() => void control("release")}>
                {busy === "release" ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <UndoIcon className="size-3.5" />
                )}
                {t("Hand back")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-8"
                disabled={busy !== null}
                title={t("Renew the control lease")}
                onClick={() => void control("take")}
              >
                <TimerIcon className="size-3.5" />
                {t("Extend")}
              </Button>
            </>
          ) : (
            <Button
              size="sm"
              variant="outline"
              className="h-8"
              disabled={busy !== null}
              onClick={() => void control("take")}
            >
              {busy === "take" ? <Loader2Icon className="size-3.5 animate-spin" /> : <HandIcon className="size-3.5" />}
              {t("Take over")}
            </Button>
          ))}

        <div className="bg-border mx-1 hidden h-5 w-px sm:block" />

        <Button
          size="sm"
          variant={status.proxy_enabled ? "secondary" : "outline"}
          className="h-8"
          disabled={busy !== null || !status.running}
          title={t("Point the device's HTTP proxy at the ARTEX recording proxy")}
          onClick={() => void toggleProxy()}
        >
          {busy === "proxy" ? <Loader2Icon className="size-3.5 animate-spin" /> : <NetworkIcon className="size-3.5" />}
          {status.proxy_enabled ? t("Unset proxy") : t("Route via {addr}", { addr: effectiveProxy })}
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-8"
          title={t("Install the recording proxy's CA: push to device, copy or download the PEM")}
          onClick={() => setCaOpen(true)}
        >
          <ShieldCheckIcon className="size-3.5" />
          {t("CA cert")}
        </Button>

        <div className="ml-auto flex items-center gap-1">
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title={t("Save screenshot")}
            disabled={!frame}
            onClick={saveScreenshot}
          >
            <CameraIcon className="size-4" />
          </Button>
          {status.running && (
            <Button
              size="icon"
              variant="outline"
              className="size-8"
              title={t("Stop mirror")}
              disabled={busy !== null}
              onClick={() => void control("stop")}
            >
              {busy === "stop" ? <Loader2Icon className="size-4 animate-spin" /> : <PowerIcon className="size-4" />}
            </Button>
          )}
        </div>
      </div>

      {(error || status.error) &&
        (() => {
          const rawErr = error || status.error || "";
          const info = classifyDeviceError(rawErr);
          return (
            <div
              role="alert"
              className="min-w-0 space-y-1 rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400"
            >
              <div className="font-medium">{info.heading}</div>
              {info.hint && <div className="text-[11px] opacity-90">{info.hint}</div>}
              <details className="pt-0.5 text-[11px]">
                <summary className="cursor-pointer select-none opacity-80 hover:opacity-100">
                  {t("Technical details")}
                </summary>
                <pre className="mt-1 max-w-full overflow-x-auto whitespace-pre-wrap break-all rounded bg-red-500/10 p-1.5 font-mono text-[10.5px]">
                  {rawErr}
                </pre>
              </details>
            </div>
          );
        })()}
      {notice && (
        <div className="flex flex-col gap-2 rounded-md border border-sky-500/40 bg-sky-500/5 px-3 py-2 text-xs text-sky-700 dark:text-sky-300">
          <span>{notice}</span>
          {viaAdbReverse && (
            <span className="flex items-start gap-1.5 font-medium">
              <CableIcon className="mt-px size-3.5 shrink-0" />
              {t(
                "adb reverse is set up: the device's {addr} is forwarded to the host's :8788, so no Wi-Fi/LAN proxy setup is needed.",
                { addr: effectiveProxy },
              )}
            </span>
          )}
          {status.proxy_enabled && (
            <div className="flex flex-wrap gap-2">
              <Button asChild size="sm" variant="outline" className="h-7 bg-transparent">
                <Link href="/function/traffic">
                  <ActivityIcon className="size-3.5" />
                  {t("Open Traffic")}
                </Link>
              </Button>
              <Button size="sm" variant="outline" className="h-7 bg-transparent" onClick={() => setCaOpen(true)}>
                <ShieldCheckIcon className="size-3.5" />
                {t("CA cert")}
              </Button>
            </div>
          )}
        </div>
      )}

      {/* Device frame */}
      <div className="flex justify-center">
        <div
          className={cn(
            "flex w-full flex-col items-stretch border bg-neutral-950 p-2.5 shadow-lg dark:border-neutral-800",
            landscape ? "rounded-[1.5rem]" : "rounded-[2rem]",
          )}
          // Width drives the height through aspect-ratio; capping it by the viewport height
          // keeps a portrait phone on screen and lets a landscape frame widen into a tablet.
          // 20px = the p-2.5 padding on both sides.
          style={{ maxWidth: `min(${frameCapPx}px, calc(${frameMaxVh}vh * ${aspect.toFixed(4)} + 20px))` }}
        >
          <div
            ref={viewRef}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: the live view receives keyboard input for the remote device.
            tabIndex={0}
            role="application"
            aria-label={t("Live device view")}
            className={cn(
              "relative overflow-hidden rounded-[1.4rem] bg-neutral-900 outline-none",
              status.operator ? "ring-2 ring-amber-500/80" : "focus-visible:ring-ring focus-visible:ring-2",
            )}
            style={{ aspectRatio: natural ? `${natural.w} / ${natural.h}` : `${devW} / ${devH}` }}
            onKeyDown={onKeyDown}
            onPaste={onPaste}
            onContextMenu={(e) => e.preventDefault()}
          >
            {canInteract && frame ? (
              <>
                {/* biome-ignore lint/performance/noImgElement: a live frame stream, not a static asset. */}
                <img
                  ref={imgRef}
                  alt={t("Live view of {name}", { name })}
                  src={`data:${frame.mime};base64,${frame.data}`}
                  draggable={false}
                  className="block size-full touch-none select-none object-contain"
                  onLoad={onFrameLoad}
                  onPointerDown={onPointerDown}
                  onPointerMove={onPointerMove}
                  onPointerUp={onPointerUp}
                  onPointerCancel={onPointerCancel}
                  onWheel={onWheel}
                />
                {gesture && (
                  <svg
                    className="pointer-events-none absolute inset-0 size-full"
                    viewBox="0 0 100 100"
                    preserveAspectRatio="none"
                    aria-hidden="true"
                  >
                    <line
                      x1={gesture.x1 * 100}
                      y1={gesture.y1 * 100}
                      x2={gesture.x2 * 100}
                      y2={gesture.y2 * 100}
                      stroke="rgb(245 158 11)"
                      strokeWidth={3}
                      strokeLinecap="round"
                      vectorEffect="non-scaling-stroke"
                    />
                  </svg>
                )}
              </>
            ) : (
              <div className="flex size-full flex-col items-center justify-center gap-3 p-6 text-center text-xs text-neutral-400">
                <SmartphoneIcon className="size-10 opacity-40" />
                {placeholder}
              </div>
            )}
          </div>

          {/* Physical navigation bar */}
          <div className="mt-2 flex items-center justify-around">
            {navKeys.map(({ keycode, label, icon: Icon }) => (
              <button
                key={keycode}
                type="button"
                title={label}
                aria-label={label}
                disabled={!canInteract}
                onClick={() => sendKey(keycode)}
                className="flex size-9 items-center justify-center rounded-full text-neutral-400 transition-colors hover:bg-white/10 hover:text-white disabled:pointer-events-none disabled:opacity-30"
              >
                <Icon className={cn("size-4", keycode === "BACK" && "-rotate-90")} />
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Text input: `adb input text` cannot type IME text reliably, so it gets its own field. */}
      <form className="flex items-center gap-2" onSubmit={submitText}>
        <div className="relative flex-1">
          <KeyboardIcon className="text-muted-foreground absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            className="h-8 pl-8 font-mono text-xs"
            value={text}
            placeholder={t("Type text into the focused field…")}
            disabled={!canInteract}
            onChange={(e) => setText(e.target.value)}
          />
        </div>
        <Button type="submit" size="sm" className="h-8" disabled={!canInteract || !text}>
          <SendHorizonalIcon className="size-3.5" />
          {t("Send")}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="h-8"
          disabled={!canInteract}
          onClick={() => sendKey("ENTER")}
        >
          {t("Enter")}
        </Button>
      </form>

      {status.running && !compact && (
        <p className="text-muted-foreground text-xs">
          {status.operator
            ? t(
                "Click to tap, drag to swipe, hold to long-press, scroll to fling. Keyboard input goes to the device. Agent device tools are paused until you press Hand back.",
              )
            : t("Interacting with the view takes control from the agent.")}
        </p>
      )}

      <CACertDialog
        open={caOpen}
        onOpenChange={setCaOpen}
        hostId={hostId}
        deviceId={deviceId}
        deviceName={name}
        canPush={canPushCA}
      />
    </div>
  );
}
