"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BinaryIcon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  Loader2Icon,
  NetworkIcon,
  RadioTowerIcon,
  RefreshCwIcon,
  RocketIcon,
  ServerIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  StethoscopeIcon,
  TerminalIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import { countHostsByOS } from "./device-meta";
import type { RevlabHost, RevlabHostOS, RevlabStatus } from "./types";

// Environment readiness strip + first-run onboarding for revlab-hostd.
// The goal is that a fresh install never shows a blank page: if no host has
// sent a heartbeat yet, the operator gets copy-paste commands that register
// one against *this* server's origin.

type ReadinessTone = "ok" | "warn" | "idle";

const TONE_DOT: Record<ReadinessTone, string> = {
  ok: "bg-emerald-500",
  warn: "bg-amber-500",
  idle: "bg-neutral-400",
};

export type ReadinessTarget = "devices" | "hosts" | "callgraph" | "screen" | "setup";

interface ReadinessBarProps {
  status: RevlabStatus | null;
  hosts: RevlabHost[];
  devicesOnline: number;
  samplesCount: number;
  proxyAddr: string;
  caBusy?: boolean;
  onNavigate?: (target: ReadinessTarget) => void;
  onDownloadCA?: () => void;
  onUpload?: () => void;
  className?: string;
}

export function ReadinessBar({
  status,
  hosts,
  devicesOnline,
  samplesCount,
  proxyAddr,
  caBusy,
  onNavigate,
  onDownloadCA,
  onUpload,
  className,
}: ReadinessBarProps) {
  const byOS = countHostsByOS(hosts);
  const hostsOnline = status?.hosts_online ?? hosts.filter((h) => h.online).length;
  const hostsTotal = status?.hosts_total ?? hosts.length;
  const caReady = status?.ca_cert_available === true;
  const streams = status?.active_streams ?? 0;

  return (
    <div className={cn("grid gap-2 sm:grid-cols-2 lg:grid-cols-5", className)}>
      <ReadinessTile
        icon={ServerIcon}
        tone={hostsOnline > 0 ? "ok" : "warn"}
        title={t("Host nodes")}
        value={`${hostsOnline}/${hostsTotal}`}
        detail={
          <span className="flex flex-wrap gap-x-2">
            <OsCount label="macOS" count={byOS.darwin} />
            <OsCount label="Windows" count={byOS.windows} />
            {byOS.linux.total > 0 && <OsCount label="Linux" count={byOS.linux} />}
          </span>
        }
        onClick={() => onNavigate?.("hosts")}
      />
      <ReadinessTile
        icon={SmartphoneIcon}
        tone={pickTone(devicesOnline > 0, hostsOnline > 0)}
        title={t("Online devices")}
        value={String(devicesOnline)}
        detail={devicesOnline > 0 ? t("Ready for takeover / install") : t("Start an emulator or connect ADB")}
        onClick={() => onNavigate?.("devices")}
      />
      <ReadinessTile
        icon={NetworkIcon}
        tone={pickTone(caReady, status !== null)}
        title={t("Recording proxy")}
        value={<span className="font-mono">{proxyAddr}</span>}
        detail={
          <span className="flex items-center gap-1.5">
            <ShieldCheckIcon className={cn("size-3", caReady ? "text-emerald-500" : "text-muted-foreground")} />
            {caReady ? t("CA ready") : t("CA not generated yet")}
            {caReady && onDownloadCA && (
              <Button
                size="xs"
                variant="ghost"
                className="-my-1 h-5 px-1.5 text-[10.5px]"
                disabled={caBusy}
                onClick={(e) => {
                  e.stopPropagation();
                  onDownloadCA();
                }}
              >
                {caBusy ? <Loader2Icon className="animate-spin" /> : <DownloadIcon />}
                {t("CA")}
              </Button>
            )}
          </span>
        }
      />
      <ReadinessTile
        icon={BinaryIcon}
        tone={samplesCount > 0 ? "ok" : "idle"}
        title={t("Uploaded samples")}
        value={String(samplesCount)}
        detail={samplesCount > 0 ? t("Open the call graph") : t("Drop an APK / IPA / ELF / PE")}
        onClick={() => (samplesCount > 0 ? onNavigate?.("callgraph") : onUpload?.())}
      />
      <ReadinessTile
        icon={RadioTowerIcon}
        tone={streams > 0 ? "ok" : "idle"}
        title={t("Live streams")}
        value={String(streams)}
        detail={serviceSummary(status)}
        onClick={() => onNavigate?.("screen")}
      />
    </div>
  );
}

function pickTone(ok: boolean, warn: boolean): ReadinessTone {
  if (ok) return "ok";
  return warn ? "warn" : "idle";
}

function serviceSummary(status: RevlabStatus | null): string {
  if (!status) return t("Connecting…");
  if (!status.enabled) return t("RevLab disabled on server");
  return status.version ? t("RevLab {version} enabled", { version: status.version }) : t("RevLab enabled");
}

function OsCount({ label, count }: { label: string; count: { online: number; total: number } }) {
  return (
    <span className={cn(count.online > 0 ? "text-foreground" : "text-muted-foreground")}>
      {label} {count.online}
      {count.total > count.online ? `/${count.total}` : ""}
    </span>
  );
}

function ReadinessTile({
  icon: Icon,
  tone,
  title,
  value,
  detail,
  onClick,
}: {
  icon: React.ComponentType<{ className?: string }>;
  tone: ReadinessTone;
  title: string;
  value: React.ReactNode;
  detail?: React.ReactNode;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className="flex items-center justify-between gap-2">
        <span className="text-muted-foreground flex items-center gap-1.5 text-[11px] font-medium tracking-wide uppercase">
          <Icon className="size-3.5" />
          {title}
        </span>
        <span className={cn("size-2 rounded-full", TONE_DOT[tone])} />
      </span>
      <span className="text-lg leading-tight font-semibold tabular-nums">{value}</span>
      {detail && <span className="text-muted-foreground block truncate text-[11px]">{detail}</span>}
    </>
  );
  const cls = "bg-card flex min-w-0 flex-col gap-1 rounded-xl border px-3 py-2.5 text-left";
  // The proxy tile hosts its own button, and nested buttons are invalid HTML.
  if (!onClick) return <div className={cls}>{body}</div>;
  return (
    <button type="button" onClick={onClick} className={cn(cls, "hover:bg-muted/50 transition-colors")}>
      {body}
    </button>
  );
}

// ---------- Copyable command block ----------

export function CopyBlock({ code, label, className }: { code: string; label?: string; className?: string }) {
  const [copied, setCopied] = React.useState(false);
  const onCopy = async () => {
    if (await copyText(code)) {
      setCopied(true);
      toast.success(t("Copied to clipboard"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("Copy failed; select the text and copy it manually"));
    }
  };
  return (
    <div className={cn("group relative overflow-hidden rounded-lg border bg-neutral-950 text-neutral-100", className)}>
      {label && (
        <div className="flex items-center gap-1.5 border-b border-white/10 px-3 py-1.5 text-[11px] text-neutral-400">
          <TerminalIcon className="size-3" />
          {label}
        </div>
      )}
      <pre className="overflow-x-auto px-3 py-2.5 pr-12 font-mono text-[12px] leading-relaxed whitespace-pre">
        {code}
      </pre>
      <Button
        size="icon-xs"
        variant="ghost"
        className="absolute top-1.5 right-1.5 text-neutral-300 hover:bg-white/10 hover:text-white"
        aria-label={t("Copy")}
        onClick={() => void onCopy()}
      >
        {copied ? <CheckIcon /> : <CopyIcon />}
      </Button>
    </div>
  );
}

// ---------- First-run onboarding ----------

type QuickStartOS = RevlabHostOS;

const QUICKSTART_OS: Array<{ id: QuickStartOS; label: string }> = [
  { id: "darwin", label: "macOS" },
  { id: "windows", label: "Windows" },
  { id: "linux", label: "Linux" },
];

export const TOKEN_PLACEHOLDER = "<ARTEX access token>";
export const REGISTER_TOKEN_PLACEHOLDER = "<ARTEX session/API token>";

// The origin never changes while the page is open, so there is nothing to subscribe to.
function subscribeNoop() {
  return () => {
    /* nothing to unsubscribe */
  };
}

// window.location is unavailable during the static prerender; the empty server
// snapshot keeps hydration consistent and the placeholder is swapped in on mount.
export function useServerOrigin(): string {
  return React.useSyncExternalStore(
    subscribeNoop,
    () => window.location.origin,
    () => "",
  );
}

export function isLoopbackOrigin(origin: string): boolean {
  try {
    const host = new URL(origin).hostname;
    return host === "localhost" || host === "::1" || host === "[::1]" || host.startsWith("127.");
  } catch {
    return false;
  }
}

// hostd accepts --endpoint to decouple the listen address from the advertised URL.
// When ARTEX runs in Docker on the same machine, binding 0.0.0.0:9100 and advertising
// --endpoint http://host.docker.internal:9100 works out of the box; for a remote LAN
// ARTEX server, swap --endpoint to http://<LAN-IP>:9100.
const LAN_IP_DETECT: Record<QuickStartOS, string> = {
  darwin: 'HOSTD_IP="$(ipconfig getifaddr en0 || ipconfig getifaddr en1)"',
  linux: "HOSTD_IP=\"$(hostname -I | awk '{print $1}')\"",
  windows:
    "$HostdIP = @((Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress)[0]",
};

export function buildHostdCommands(os: QuickStartOS, origin: string): { build: string; run: string } {
  const server = origin || "http://<artex-server>:8787";
  const heartbeat = `${server}/api/revlab/hosts/heartbeat`;
  if (os === "windows") {
    return {
      build: [
        "# In the ARTEX repo (Go 1.22+). PowerShell on Windows:",
        "$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; go build -trimpath -o revlab-hostd.exe ./cmd/revlab-hostd",
        "# Cross-compile from macOS / Linux instead:",
        "#   GOOS=windows GOARCH=amd64 go build -trimpath -o revlab-hostd.exe ./cmd/revlab-hostd",
        "#   or: scripts/build-revlab-desktop.sh --win",
      ].join("\n"),
      run: [
        "# 1. Shared bearer secret matching ARTEX_REVLAB_HOSTD_TOKEN on the server.",
        `$env:REVLAB_HOSTD_TOKEN = '${TOKEN_PLACEHOLDER}'`,
        "# 2. ARTEX session/API token authenticating heartbeats to /api/revlab/hosts/heartbeat.",
        `$env:REVLAB_REGISTER_TOKEN = '${REGISTER_TOKEN_PLACEHOLDER}'`,
        LAN_IP_DETECT.windows,
        ".\\revlab-hostd.exe -probe-only   # self-check: lists detected tools & devices",
        "# Same-machine Docker ARTEX: advertise http://host.docker.internal:9100 (for remote LAN server, use http://$($HostdIP):9100).",
        '.\\revlab-hostd.exe -listen "0.0.0.0:9100" --endpoint "http://host.docker.internal:9100" -host-name $env:COMPUTERNAME `',
        `  -register-url "${heartbeat}"`,
      ].join("\n"),
    };
  }
  const hostName = os === "darwin" ? '"$(scutil --get ComputerName)"' : '"$(hostname)"';
  return {
    build: [
      "# In the ARTEX repo (Go 1.22+):",
      "go build -trimpath -o revlab-hostd ./cmd/revlab-hostd",
      ...(os === "darwin" ? ["# or the desktop sidecar: scripts/build-revlab-desktop.sh --mac"] : []),
    ].join("\n"),
    run: [
      "# 1. Shared bearer secret matching ARTEX_REVLAB_HOSTD_TOKEN on the server.",
      `export REVLAB_HOSTD_TOKEN='${TOKEN_PLACEHOLDER}'`,
      "# 2. ARTEX session/API token authenticating heartbeats to /api/revlab/hosts/heartbeat.",
      `export REVLAB_REGISTER_TOKEN='${REGISTER_TOKEN_PLACEHOLDER}'`,
      LAN_IP_DETECT[os],
      "./revlab-hostd -probe-only   # self-check: lists detected tools & devices",
      "# Same-machine Docker ARTEX: advertise http://host.docker.internal:9100 (for remote LAN server, use http://$HOSTD_IP:9100).",
      `./revlab-hostd -listen "0.0.0.0:9100" --endpoint "http://host.docker.internal:9100" -host-name ${hostName} \\`,
      `  -register-url "${heartbeat}"`,
    ].join("\n"),
  };
}

// The server only sends its hostd token to ARTEX_REVLAB_HOSTD_URL, loopback, or
// hosts in ARTEX_REVLAB_HOST_ALLOWLIST; without these, every server -> hostd call
// (probe, screen, install, emulator start) gets 401 from hostd.
export const SERVER_ENV_SNIPPET = [
  "# ARTEX server: export in the shell that runs compose (or put KEY=value lines in .env):",
  `export ARTEX_REVLAB_HOSTD_TOKEN='${TOKEN_PLACEHOLDER}'   # same value as REVLAB_HOSTD_TOKEN on the host`,
  "export ARTEX_REVLAB_HOST_ALLOWLIST='host.docker.internal,192.168.0.0/16'   # Docker host + your hostd LAN CIDRs",
  "export ARTEX_MCP_ALLOW_LOCAL=1   # Remote HTTP MCP may reach LAN / loopback hostd (compose default)",
  "docker compose -f docker-compose.yml -f docker-compose.revlab.yml up -d",
].join("\n");

interface HostdQuickStartProps {
  /** "hero" is the empty-state card; "inline" drops the outer chrome for dialogs. */
  variant?: "hero" | "inline";
  refreshing?: boolean;
  onRefresh?: () => void;
  /** Opens the Setup / Doctor tab with per-dependency install guides. */
  onOpenDoctor?: () => void;
  className?: string;
}

export function HostdQuickStart({
  variant = "hero",
  refreshing,
  onRefresh,
  onOpenDoctor,
  className,
}: HostdQuickStartProps) {
  const origin = useServerOrigin();
  const [os, setOS] = React.useState<QuickStartOS>("darwin");

  // Default the tab to the OS the operator is browsing from; that is usually
  // the machine with the emulators on it.
  React.useEffect(() => {
    const ua = window.navigator.userAgent;
    if (/Windows/i.test(ua)) setOS("windows");
    else if (/Linux/i.test(ua) && !/Android/i.test(ua)) setOS("linux");
  }, []);

  const cmds = buildHostdCommands(os, origin);
  const loopback = origin !== "" && isLoopbackOrigin(origin);

  return (
    <section
      className={cn(
        variant === "hero" && "from-primary/5 rounded-2xl border bg-gradient-to-br to-transparent p-5",
        "flex flex-col gap-4",
        className,
      )}
    >
      {variant === "hero" && (
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <RocketIcon className="text-primary size-4" />
              {t("Connect your first RevLab host")}
            </h2>
            <p className="text-muted-foreground max-w-3xl text-sm">
              {t(
                "No revlab-hostd has checked in yet. Run it on the macOS / Windows machine that has your emulators, IDA, Frida or USB phones: it probes the toolchain, lists devices and sends a heartbeat here every 30 s.",
              )}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {onOpenDoctor && (
              <Button size="sm" variant="outline" onClick={onOpenDoctor}>
                <StethoscopeIcon />
                {t("What do I need to install?")}
              </Button>
            )}
            <Button size="sm" variant="outline" disabled={refreshing} onClick={onRefresh}>
              <RefreshCwIcon className={cn(refreshing && "animate-spin")} />
              {t("I've started it, check again")}
            </Button>
          </div>
        </header>
      )}

      <ol className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <li className="flex min-w-0 flex-col gap-2">
          <StepTitle n={1} title={t("Give the server the hostd token")} />
          <p className="text-muted-foreground text-xs">
            {t(
              "ARTEX only sends its hostd token to allow-listed addresses; without it every probe, screen and install call is rejected by hostd. Set these on the ARTEX server, then restart it.",
            )}
          </p>
          <CopyBlock code={SERVER_ENV_SNIPPET} label={t("ARTEX server")} />
          <div className="text-muted-foreground flex flex-wrap items-center gap-1.5 text-[11px]">
            <Badge variant="outline" className="font-mono">
              ARTEX_REVLAB_HOSTD_TOKEN = REVLAB_HOSTD_TOKEN
            </Badge>
            {t("must be the same secret on both sides.")}
          </div>
        </li>

        <li className="flex min-w-0 flex-col gap-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <StepTitle n={2} title={t("Start revlab-hostd on the device host")} />
            <div className="bg-muted inline-flex rounded-lg p-0.5" role="tablist" aria-label={t("Host OS")}>
              {QUICKSTART_OS.map((o) => (
                <button
                  key={o.id}
                  type="button"
                  role="tab"
                  aria-selected={os === o.id}
                  onClick={() => setOS(o.id)}
                  className={cn(
                    "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                    os === o.id ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>
          <CopyBlock code={cmds.build} label={t("Build")} />
          <CopyBlock code={cmds.run} label={os === "windows" ? "PowerShell" : "zsh / bash"} />
          <ul className="text-muted-foreground list-disc space-y-0.5 pl-4 text-[11.5px]">
            <li>
              {t(
                "Set REVLAB_HOSTD_TOKEN (matching ARTEX_REVLAB_HOSTD_TOKEN on the server) and REVLAB_REGISTER_TOKEN (your ARTEX session/API token for heartbeat registration).",
              )}
            </li>
            <li>
              {t(
                "Use --endpoint http://host.docker.internal:9100 when ARTEX runs in Docker on the same machine, or http://<host-lan-ip>:9100 for a remote ARTEX server.",
              )}
            </li>
            {loopback && (
              <li className="text-amber-700 dark:text-amber-400">
                <AlertTriangleIcon className="mr-1 inline size-3 align-[-2px]" />
                {t(
                  "You opened ARTEX via {origin}. A host on another machine cannot reach that; swap it for this server's LAN IP.",
                  { origin },
                )}
              </li>
            )}
            <li>
              {t(
                "MuMu / LDPlayer / AVD / redroid and adb on PATH are detected automatically; set ANDROID_HOME if the SDK lives elsewhere.",
              )}
            </li>
          </ul>
        </li>
      </ol>

      {variant === "hero" && (
        <div className="text-muted-foreground flex items-center gap-2 border-t pt-3 text-xs">
          <Loader2Icon className="size-3.5 animate-spin" />
          {t("Waiting for the first heartbeat… this page refreshes every 15 s.")}
        </div>
      )}
    </section>
  );
}

function StepTitle({ n, title }: { n: number; title: string }) {
  return (
    <h3 className="flex items-center gap-2 text-sm font-semibold">
      <span className="bg-primary text-primary-foreground flex size-5 items-center justify-center rounded-full text-[11px]">
        {n}
      </span>
      {title}
    </h3>
  );
}
