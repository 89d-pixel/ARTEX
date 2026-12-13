"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  BriefcaseIcon,
  CodeIcon,
  FilterIcon,
  FilterXIcon,
  GitCompareArrowsIcon,
  LinkIcon,
  Loader2Icon,
  NetworkIcon,
  PackageSearchIcon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  Trash2Icon,
  UnlinkIcon,
  UploadIcon,
  WandSparklesIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import {
  attachBusinessProjectObject,
  createBusinessProject,
  deleteBusinessProject,
  detachBusinessProjectObject,
  diffTargets,
  inheritSymbols,
  updateBusinessProject,
} from "./api";
import { deviceKey, present, targetLabel } from "./device-meta";
import { projectKindLabel, shortSha } from "./project-list";
import type {
  RevlabBusinessProject,
  RevlabDevice,
  RevlabDiffNodeItem,
  RevlabProjectObject,
  RevlabProjectObjectRole,
  RevlabTarget,
  RevlabTargetDiff,
} from "./types";

// 业务项目 = 一个研究课题（如「登录姿势」），可挂载多个共享样本（主样本、历史版本、SO 组件、伴生 App）。
// 样本本体（RevlabTarget）在多个业务项目间共享，所以解绑/删除业务项目永远不删样本。

export type BusinessProjectSubView = "overview" | "code" | "graph" | "screen" | "research" | "tasks" | "report";

export interface BusinessProjectsPanelProps {
  projects: RevlabBusinessProject[];
  targets: RevlabTarget[];
  devices: RevlabDevice[];
  loading?: boolean;
  activeBusinessProjectId?: string | null;
  onSelectBusinessProject: (id: string | null) => void;
  onProjectsChange: (next: RevlabBusinessProject[]) => void;
  onOpenTarget: (targetId: string, sub?: BusinessProjectSubView, projectId?: string) => void;
  onUploadToProject: (businessProjectId: string, source: "upload" | "device") => void;
}

const ROLE_META: Record<RevlabProjectObjectRole, { label: string; className: string; order: number }> = {
  primary: { label: t("Primary sample"), className: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300", order: 0 },
  version: { label: t("Version"), className: "bg-sky-500/15 text-sky-700 dark:text-sky-300", order: 1 },
  component: { label: t("Component"), className: "bg-violet-500/15 text-violet-700 dark:text-violet-300", order: 2 },
  companion: { label: t("Companion"), className: "bg-teal-500/15 text-teal-700 dark:text-teal-300", order: 3 },
};

const ROLE_OPTIONS: Array<{ value: RevlabProjectObjectRole; hint: string }> = [
  { value: "primary", hint: t("Main sample for the investigation") },
  { value: "version", hint: t("Other versions of the same app for comparison") },
  { value: "component", hint: t("Shared library (.so), plugin or dynamically delivered module") },
  { value: "companion", hint: t("Companion apps, server-side components, etc.") },
];

const VERSION_TAG_PRESETS = ["v1.0", "v2.0", "arm64-so"];

// Radix Select 不允许空字符串作为 item value，用哨兵值表示「不绑定设备」。
const NO_DEVICE = "__none__";

const DIFF_LIST_LIMIT = 300;

function roleMeta(role: string | undefined) {
  return (
    ROLE_META[role as RevlabProjectObjectRole] ?? { label: present(role) ?? t("unknown"), className: "", order: 9 }
  );
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function sortObjects(objects: RevlabProjectObject[]): RevlabProjectObject[] {
  return [...objects].sort(
    (a, b) =>
      roleMeta(a.role).order - roleMeta(b.role).order ||
      (a.version_tag ?? "").localeCompare(b.version_tag ?? "", undefined, { numeric: true }) ||
      (a.added_at ?? "").localeCompare(b.added_at ?? ""),
  );
}

function projectDevice(p: RevlabBusinessProject, devices: RevlabDevice[]): RevlabDevice | undefined {
  if (!present(p.default_device_id)) return undefined;
  const key = deviceKey({ id: p.default_device_id as string, host_id: p.default_host_id });
  return devices.find((d) => deviceKey(d) === key) ?? devices.find((d) => d.id === p.default_device_id);
}

function objectLabel(obj: RevlabProjectObject, targetsById: Map<string, RevlabTarget>): string {
  const t = targetsById.get(obj.target_id);
  return present(obj.label) ?? (t ? targetLabel(t) : obj.target_id);
}

function matchesProject(p: RevlabBusinessProject, q: string, targetsById: Map<string, RevlabTarget>): boolean {
  if (!q) return true;
  const hay = [
    p.name,
    p.description,
    p.research_goal,
    ...p.objects.flatMap((o) => [objectLabel(o, targetsById), o.package_name, o.version_tag, o.sha256]),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

/** 对比候选：业务项目内的对象，或（全局快速对比时）所有样本。 */
interface DiffCandidate {
  id: string;
  label: string;
  role?: RevlabProjectObjectRole;
  versionTag?: string;
  sha256?: string;
}

interface DiffContext {
  /** 空字符串 = 不属于任何业务项目的全局快速对比（api 会落到 /projects/compare/diff）。 */
  projectId: string;
  title: string;
  candidates: DiffCandidate[];
}

// ---------------------------------------------------------------------------
// Panel
// ---------------------------------------------------------------------------

export function BusinessProjectsPanel({
  projects,
  targets,
  devices,
  loading = false,
  activeBusinessProjectId,
  onSelectBusinessProject,
  onProjectsChange,
  onOpenTarget,
  onUploadToProject,
}: BusinessProjectsPanelProps) {
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<"all" | "active" | "archived">("active");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<RevlabBusinessProject | null>(null);
  const [attachTo, setAttachTo] = React.useState<RevlabBusinessProject | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<RevlabBusinessProject | null>(null);
  const [pendingDetach, setPendingDetach] = React.useState<{
    project: RevlabBusinessProject;
    object: RevlabProjectObject;
  } | null>(null);
  const [diffCtx, setDiffCtx] = React.useState<DiffContext | null>(null);

  const targetsById = React.useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);

  // 回调里总是基于最新列表做替换，避免并发操作（例如先后两次挂载）互相覆盖。
  const projectsRef = React.useRef(projects);
  projectsRef.current = projects;
  const replaceProject = React.useCallback(
    (next: RevlabBusinessProject) => {
      const list = projectsRef.current;
      const exists = list.some((p) => p.id === next.id);
      onProjectsChange(exists ? list.map((p) => (p.id === next.id ? next : p)) : [next, ...list]);
    },
    [onProjectsChange],
  );

  const counts = React.useMemo(() => {
    let active = 0;
    for (const p of projects) if (p.status !== "archived") active += 1;
    return { all: projects.length, active, archived: projects.length - active };
  }, [projects]);

  const q = query.trim().toLowerCase();
  const visible = projects.filter(
    (p) =>
      (statusFilter === "all" || (statusFilter === "archived") === (p.status === "archived")) &&
      matchesProject(p, q, targetsById),
  );
  const activeProject = projects.find((p) => p.id === activeBusinessProjectId);
  const comparableProjects = React.useMemo(() => projects.filter((p) => p.objects.length >= 2), [projects]);

  const openProjectDiff = (p: RevlabBusinessProject) => {
    setDiffCtx({
      projectId: p.id,
      title: p.name,
      candidates: sortObjects(p.objects).map((o) => ({
        id: o.target_id,
        label: objectLabel(o, targetsById),
        role: o.role,
        versionTag: present(o.version_tag),
        sha256: o.sha256,
      })),
    });
  };

  const openQuickDiff = () => {
    const targetProject =
      activeProject && activeProject.objects.length >= 2 ? activeProject : comparableProjects[0];
    if (!targetProject) {
      toast.info(t("Attach at least two research items to a business project to compare versions."));
      return;
    }
    openProjectDiff(targetProject);
  };

  const handleDetach = async (project: RevlabBusinessProject, object: RevlabProjectObject) => {
    try {
      await detachBusinessProjectObject(project.id, object.target_id);
      const latest = projectsRef.current.find((p) => p.id === project.id) ?? project;
      replaceProject({ ...latest, objects: latest.objects.filter((o) => o.target_id !== object.target_id) });
      toast.success(
        t("Detached “{sample}” from “{project}”. The sample was kept.", {
          project: project.name,
          sample: objectLabel(object, targetsById),
        }),
      );
    } catch (e) {
      toast.error(t("Failed to detach sample: {error}", { error: errText(e) }));
      throw e;
    }
  };

  const handleDelete = async (project: RevlabBusinessProject) => {
    try {
      await deleteBusinessProject(project.id);
      onProjectsChange(projectsRef.current.filter((p) => p.id !== project.id));
      if (activeBusinessProjectId === project.id) onSelectBusinessProject(null);
      toast.success(t("Deleted business project “{name}”. All shared samples were kept.", { name: project.name }));
    } catch (e) {
      toast.error(t("Failed to delete business project: {error}", { error: errText(e) }));
      throw e;
    }
  };

  // 列表区四种状态：首屏加载 / 完全没有项目 / 筛选后为空 / 卡片网格。
  let listBody: React.ReactNode;
  if (loading && projects.length === 0) {
    listBody = (
      <div className="text-muted-foreground flex min-h-[160px] items-center justify-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" />
        {t("Loading business projects…")}
      </div>
    );
  } else if (projects.length === 0) {
    listBody = (
      <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed p-6 text-center">
        <BriefcaseIcon className="text-muted-foreground size-8 opacity-50" />
        <div className="space-y-1">
          <div className="text-sm font-semibold">{t("No business projects yet")}</div>
          <p className="text-muted-foreground max-w-lg text-xs">
            {t(
              "Group samples by research topic. For example, create an empty “Login flow” project and set a goal. Then attach the primary sample, older versions, shared libraries or companion apps to compare versions and inherit symbol mappings.",
            )}
          </p>
        </div>
        <Button size="sm" onClick={() => setCreateOpen(true)}>
          <PlusIcon className="size-3.5" />
          {t("New business project")}
        </Button>
      </div>
    );
  } else if (visible.length === 0) {
    listBody = (
      <p className="text-muted-foreground rounded-xl border border-dashed p-6 text-center text-sm">
        {t("No business projects match the current search or status filter.")}
      </p>
    );
  } else {
    listBody = (
      <div className="grid min-w-0 gap-3 lg:grid-cols-2">
        {visible.map((p) => (
          <BusinessProjectCard
            key={p.id}
            project={p}
            device={projectDevice(p, devices)}
            targetsById={targetsById}
            filtering={p.id === activeBusinessProjectId}
            onToggleFilter={() => onSelectBusinessProject(p.id === activeBusinessProjectId ? null : p.id)}
            onOpenTarget={onOpenTarget}
            onAttach={() => setAttachTo(p)}
            onUpload={(source) => onUploadToProject(p.id, source)}
            onDetach={(object) => setPendingDetach({ project: p, object })}
            onEdit={() => setEditing(p)}
            onDelete={() => setPendingDelete(p)}
            onDiff={() => openProjectDiff(p)}
          />
        ))}
      </div>
    );
  }

  return (
    <section className="flex min-w-0 flex-col gap-3">
      {/* 标题 + 操作栏 */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <BriefcaseIcon className="text-muted-foreground size-4 shrink-0" />
          <h2 className="truncate text-sm font-semibold">{t("Business projects")}</h2>
          <span className="text-muted-foreground text-xs tabular-nums">{projects.length}</span>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {targets.length >= 2 && (
            <Button
              size="sm"
              variant="outline"
              className="h-8"
              disabled={comparableProjects.length === 0}
              title={
                comparableProjects.length === 0
                  ? t("Attach at least two research items to a business project to compare versions.")
                  : undefined
              }
              onClick={openQuickDiff}
            >
              <GitCompareArrowsIcon className="size-3.5" />
              {t("Quick version comparison")}
            </Button>
          )}
          <Button size="sm" className="h-8" onClick={() => setCreateOpen(true)}>
            <PlusIcon className="size-3.5" />
            {t("New business project")}
          </Button>
        </div>
      </div>

      {projects.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex h-8 w-fit items-center rounded-lg bg-muted p-0.5 text-xs">
            {(
              [
                ["active", t("Ongoing")],
                ["archived", t("Archived")],
                ["all", t("All")],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={statusFilter === id}
                onClick={() => setStatusFilter(id)}
                className={cn(
                  "inline-flex h-7 items-center gap-1 rounded-md px-2.5 transition-colors",
                  statusFilter === id
                    ? "bg-background text-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {label}
                <span className="text-muted-foreground tabular-nums">{counts[id]}</span>
              </button>
            ))}
          </div>
          <div className="relative w-full sm:ml-auto sm:w-72">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("Search by project name, goal, sample or version")}
              aria-label={t("Search business projects")}
              className="h-8 pl-8 text-xs"
            />
          </div>
        </div>
      )}

      {activeProject && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-indigo-500/30 bg-indigo-500/5 px-3 py-2 text-xs">
          <FilterIcon className="size-3.5 shrink-0 text-indigo-600 dark:text-indigo-300" />
          <span className="min-w-0 flex-1 truncate">
            {t("Samples below filtered by “{name}” · Research items: {count}", {
              name: activeProject.name,
              count: activeProject.objects.length,
            })}
          </span>
          <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" onClick={() => onSelectBusinessProject(null)}>
            <FilterXIcon className="size-3" />
            {t("Clear filter")}
          </Button>
        </div>
      )}

      {listBody}

      <ProjectFormDialog
        mode="create"
        open={createOpen}
        onOpenChange={setCreateOpen}
        targets={targets}
        devices={devices}
        onSaved={(p) => {
          replaceProject(p);
          setStatusFilter((s) => (s === "archived" ? "active" : s));
        }}
      />
      <ProjectFormDialog
        mode="edit"
        open={!!editing}
        project={editing ?? undefined}
        onOpenChange={(open) => !open && setEditing(null)}
        targets={targets}
        devices={devices}
        onSaved={replaceProject}
      />
      <AttachObjectDialog
        project={attachTo}
        targets={targets}
        onOpenChange={(open) => !open && setAttachTo(null)}
        onAttached={replaceProject}
      />
      <ConfirmDialog
        open={!!pendingDetach}
        title={t("Detach research item?")}
        description={
          pendingDetach
            ? t(
                "Only the link between “{sample}” and business project “{project}” will be removed. The shared sample, call graph and symbol mappings will be kept. You can attach it again later.",
                { sample: objectLabel(pendingDetach.object, targetsById), project: pendingDetach.project.name },
              )
            : ""
        }
        confirmLabel={t("Detach")}
        confirmIcon={<UnlinkIcon />}
        onOpenChange={(open) => !open && setPendingDetach(null)}
        onConfirm={() =>
          pendingDetach ? handleDetach(pendingDetach.project, pendingDetach.object) : Promise.resolve()
        }
      />
      <ConfirmDialog
        open={!!pendingDelete}
        title={t("Delete business project?")}
        description={
          pendingDelete
            ? t(
                "Business project “{name}”, its item links ({count}) and project notes will be deleted. All shared samples will remain available in the sample list and other business projects. This cannot be undone.",
                { name: pendingDelete.name, count: pendingDelete.objects.length },
              )
            : ""
        }
        confirmLabel={t("Delete business project")}
        confirmIcon={<Trash2Icon />}
        onOpenChange={(open) => !open && setPendingDelete(null)}
        onConfirm={() => (pendingDelete ? handleDelete(pendingDelete) : Promise.resolve())}
      />
      <DiffDialog context={diffCtx} onOpenChange={(open) => !open && setDiffCtx(null)} />
    </section>
  );
}

// ---------------------------------------------------------------------------
// Card
// ---------------------------------------------------------------------------

function BusinessProjectCard({
  project: p,
  device,
  targetsById,
  filtering,
  onToggleFilter,
  onOpenTarget,
  onAttach,
  onUpload,
  onDetach,
  onEdit,
  onDelete,
  onDiff,
}: {
  project: RevlabBusinessProject;
  device?: RevlabDevice;
  targetsById: Map<string, RevlabTarget>;
  filtering: boolean;
  onToggleFilter: () => void;
  onOpenTarget: BusinessProjectsPanelProps["onOpenTarget"];
  onAttach: () => void;
  onUpload: (source: "upload" | "device") => void;
  onDetach: (object: RevlabProjectObject) => void;
  onEdit: () => void;
  onDelete: () => void;
  onDiff: () => void;
}) {
  const objects = React.useMemo(() => sortObjects(p.objects), [p.objects]);
  const archived = p.status === "archived";
  const deviceName = device?.name ?? present(p.default_device_id);

  return (
    <article
      className={cn(
        "flex min-w-0 flex-col gap-2.5 rounded-xl border p-3.5 transition-colors hover:border-foreground/20",
        filtering && "border-indigo-500/50 ring-2 ring-indigo-500/15",
        archived && "opacity-80",
      )}
    >
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="truncate text-sm font-semibold" title={p.name}>
              {p.name}
            </span>
            <Badge
              variant={archived ? "outline" : "secondary"}
              className={cn(
                "h-5 shrink-0 px-1.5 text-[11px]",
                !archived && "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
              )}
            >
              {archived ? t("Archived") : t("Ongoing")}
            </Badge>
          </div>
          {present(p.description) && (
            <p className="text-muted-foreground mt-0.5 line-clamp-1 text-xs" title={p.description}>
              {p.description}
            </p>
          )}
        </div>
        <div className="flex shrink-0 items-center">
          <Button
            size="icon"
            variant="ghost"
            className="text-muted-foreground size-7"
            title={t("Edit business project")}
            aria-label={t("Edit business project")}
            onClick={onEdit}
          >
            <PencilIcon className="size-3.5" />
          </Button>
          <Button
            size="icon"
            variant="ghost"
            className="text-muted-foreground size-7 hover:text-red-600"
            title={t("Delete business project")}
            aria-label={t("Delete business project")}
            onClick={onDelete}
          >
            <Trash2Icon className="size-3.5" />
          </Button>
        </div>
      </div>

      <div className="rounded-lg bg-muted/50 px-2.5 py-2 text-xs">
        <span className="text-muted-foreground">{t("Research goal:")}</span>
        {present(p.research_goal) ? (
          <span className="line-clamp-2 inline break-words" title={p.research_goal}>
            {p.research_goal}
          </span>
        ) : (
          <span className="text-muted-foreground opacity-70">{t("Not specified")}</span>
        )}
      </div>

      <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-xs">
        <SmartphoneIcon className="size-3 shrink-0" />
        {deviceName ? (
          <>
            <span className="truncate">{t("Default device: {name}", { name: deviceName })}</span>
            <span
              className={cn("size-1.5 shrink-0 rounded-full", device?.online ? "bg-emerald-500" : "bg-neutral-400")}
              title={device?.online ? t("Online") : t("Offline or not found")}
            />
          </>
        ) : (
          <span className="opacity-70">{t("No default device bound")}</span>
        )}
      </div>

      {/* 研究对象 */}
      <div className="flex flex-col gap-1.5">
        <div className="text-muted-foreground flex items-center justify-between text-[11px] font-medium">
          <span>{t("Research items · {count}", { count: objects.length })}</span>
        </div>
        {objects.length === 0 ? (
          <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-3 text-center text-xs">
            {t("Empty project. Attach an existing sample, upload a new one or import one from an emulator.")}
          </p>
        ) : (
          <ul className="flex flex-col gap-1.5">
            {objects.map((o) => (
              <ProjectObjectRow
                key={o.target_id}
                object={o}
                label={objectLabel(o, targetsById)}
                missing={!targetsById.has(o.target_id) && targetsById.size > 0}
                onOpen={(sub) => onOpenTarget(o.target_id, sub, p.id)}
                onDetach={() => onDetach(o)}
              />
            ))}
          </ul>
        )}
      </div>

      <div className="mt-auto flex flex-wrap items-center gap-1.5 pt-1">
        <Button size="sm" variant="outline" className="h-7" onClick={onAttach}>
          <LinkIcon className="size-3.5" />
          {t("Attach existing sample")}
        </Button>
        <Button size="sm" variant="outline" className="h-7" onClick={() => onUpload("upload")}>
          <UploadIcon className="size-3.5" />
          {t("Upload new sample")}
        </Button>
        <Button size="sm" variant="outline" className="h-7" onClick={() => onUpload("device")}>
          <PackageSearchIcon className="size-3.5" />
          {t("Import from emulator")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-7"
          disabled={objects.length < 2}
          title={objects.length < 2 ? t("Attach at least two research items to compare them") : undefined}
          onClick={onDiff}
        >
          <GitCompareArrowsIcon className="size-3.5" />
          {t("Version comparison")}
        </Button>
        <Button
          size="sm"
          variant={filtering ? "default" : "ghost"}
          className="h-7 sm:ml-auto"
          aria-pressed={filtering}
          onClick={onToggleFilter}
        >
          {filtering ? <FilterXIcon className="size-3.5" /> : <FilterIcon className="size-3.5" />}
          {filtering ? t("Remove filter") : t("Filter sample list")}
        </Button>
      </div>
    </article>
  );
}

function ProjectObjectRow({
  object: o,
  label,
  missing,
  onOpen,
  onDetach,
}: {
  object: RevlabProjectObject;
  label: string;
  missing: boolean;
  onOpen: (sub: BusinessProjectSubView) => void;
  onDetach: () => void;
}) {
  const role = roleMeta(o.role);
  return (
    <li className="group/obj flex min-w-0 flex-col gap-1.5 rounded-lg border px-2.5 py-2 transition-colors hover:bg-muted/40 sm:flex-row sm:items-center">
      <button
        type="button"
        onClick={() => onOpen("overview")}
        className="min-w-0 flex-1 text-left"
        title={t("Open this item's workspace")}
      >
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <Badge className={cn("h-5 shrink-0 px-1.5 text-[11px]", role.className)}>{role.label}</Badge>
          {present(o.version_tag) && (
            <Badge variant="outline" className="h-5 shrink-0 px-1.5 font-mono text-[11px]">
              {o.version_tag}
            </Badge>
          )}
          <span className="min-w-0 truncate text-xs font-medium" title={label}>
            {label}
          </span>
          {missing && (
            <Badge variant="outline" className="h-5 px-1.5 text-[11px] text-amber-700 dark:text-amber-300">
              {t("Sample not in the current list")}
            </Badge>
          )}
        </div>
        <div className="text-muted-foreground mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
          {present(o.kind) && <span className="font-mono">{projectKindLabel(o.kind as RevlabTarget["kind"])}</span>}
          {present(o.platform) && <span className="font-mono">{o.platform}</span>}
          <span className="font-mono" title={o.sha256}>
            sha256:{shortSha(o.sha256)}
          </span>
          <span className="tabular-nums">
            {t("Nodes: {nodes} · Flows: {flows} · Sinks: {sinks}", {
              nodes: o.node_count,
              flows: o.flow_count,
              sinks: o.sink_count,
            })}
          </span>
        </div>
        {present(o.notes) && (
          <div className="text-muted-foreground mt-0.5 line-clamp-1 text-[11px] italic" title={o.notes}>
            {t("Notes: {notes}", { notes: o.notes ?? "" })}
          </div>
        )}
      </button>
      <div className="flex shrink-0 items-center gap-0.5 self-end sm:self-center">
        <Button size="sm" variant="ghost" className="h-6 px-1.5 text-[11px]" onClick={() => onOpen("overview")}>
          <ArrowRightIcon className="size-3" />
          {t("Sample workspace")}
        </Button>
        <Button size="sm" variant="ghost" className="h-6 px-1.5 text-[11px]" onClick={() => onOpen("code")}>
          <CodeIcon className="size-3" />
          {t("Code")}
        </Button>
        <Button size="sm" variant="ghost" className="h-6 px-1.5 text-[11px]" onClick={() => onOpen("graph")}>
          <NetworkIcon className="size-3" />
          {t("Call graph")}
        </Button>
        <Button
          size="icon"
          variant="ghost"
          className="text-muted-foreground size-6 hover:text-red-600"
          title={t("Detach without deleting the sample")}
          aria-label={t("Detach research item")}
          onClick={onDetach}
        >
          <UnlinkIcon className="size-3" />
        </Button>
      </div>
    </li>
  );
}

// ---------------------------------------------------------------------------
// Create / edit
// ---------------------------------------------------------------------------

function DeviceSelect({
  devices,
  value,
  onChange,
  id,
}: {
  devices: RevlabDevice[];
  value: string;
  onChange: (key: string) => void;
  id?: string;
}) {
  // 已保存的设备可能当前不在主机上报列表里，仍要显示出来，否则 Select 会显示成空白。
  const known = value === NO_DEVICE || devices.some((d) => deviceKey(d) === value);
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger id={id} className="w-full">
        <SelectValue placeholder={t("Leave unbound")} />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={NO_DEVICE}>{t("Do not bind a default device")}</SelectItem>
        {!known && (
          <SelectItem value={value}>
            {t("{name} (currently unavailable)", { name: value.split("/").pop() || value })}
          </SelectItem>
        )}
        {devices.map((d) => (
          <SelectItem key={deviceKey(d)} value={deviceKey(d)}>
            <span className={cn("size-1.5 rounded-full", d.online ? "bg-emerald-500" : "bg-neutral-400")} />
            {d.name}
            <span className="text-muted-foreground text-xs">
              {d.platform}
              {d.host_name ? ` · ${d.host_name}` : ""}
            </span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function ProjectFormDialog({
  mode,
  open,
  project,
  targets,
  devices,
  onOpenChange,
  onSaved,
}: {
  mode: "create" | "edit";
  open: boolean;
  project?: RevlabBusinessProject;
  targets: RevlabTarget[];
  devices: RevlabDevice[];
  onOpenChange: (open: boolean) => void;
  onSaved: (p: RevlabBusinessProject) => void;
}) {
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [deviceValue, setDeviceValue] = React.useState(NO_DEVICE);
  const [archived, setArchived] = React.useState(false);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [targetQuery, setTargetQuery] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const formId = React.useId();

  // 每次打开时用项目当前值重置表单；关闭期间不动，避免关闭动画里内容闪变。
  React.useEffect(() => {
    if (!open) return;
    setName(project?.name ?? "");
    setDescription(project?.description ?? "");
    setGoal(project?.research_goal ?? "");
    setDeviceValue(
      present(project?.default_device_id)
        ? deviceKey({ id: project?.default_device_id as string, host_id: project?.default_host_id })
        : NO_DEVICE,
    );
    setArchived(project?.status === "archived");
    setSelected(new Set());
    setTargetQuery("");
  }, [open, project]);

  const tq = targetQuery.trim().toLowerCase();
  const visibleTargets = targets.filter(
    (t) => !tq || [targetLabel(t), t.package_name, t.sha256].filter(Boolean).join(" ").toLowerCase().includes(tq),
  );

  const submit = async () => {
    const trimmed = name.trim();
    if (!trimmed) {
      toast.error(t("Enter a business project name"));
      return;
    }
    const device = deviceValue === NO_DEVICE ? undefined : devices.find((d) => deviceKey(d) === deviceValue);
    // 设备不在当前列表时（离线主机）保留原绑定，而不是静默清空。
    const keepOriginal = deviceValue !== NO_DEVICE && !device;
    const deviceFields = keepOriginal
      ? { default_device_id: project?.default_device_id ?? "", default_host_id: project?.default_host_id ?? "" }
      : { default_device_id: device?.id ?? "", default_host_id: device?.host_id ?? "" };
    setBusy(true);
    try {
      if (mode === "create") {
        const created = await createBusinessProject({
          name: trimmed,
          description: description.trim() || undefined,
          research_goal: goal.trim() || undefined,
          default_device_id: deviceFields.default_device_id || undefined,
          default_host_id: deviceFields.default_host_id || undefined,
          target_ids: selected.size ? [...selected] : undefined,
        });
        onSaved(created);
        toast.success(
          selected.size
            ? t("Created “{name}” · Samples attached: {count}", { name: created.name, count: selected.size })
            : t("Created empty project “{name}”", { name: created.name }),
        );
      } else if (project) {
        const updated = await updateBusinessProject(project.id, {
          name: trimmed,
          description: description.trim(),
          research_goal: goal.trim(),
          status: archived ? "archived" : "active",
          ...deviceFields,
        });
        onSaved(updated);
        toast.success(t("Saved “{name}”", { name: updated.name }));
      }
      onOpenChange(false);
    } catch (e) {
      toast.error(
        mode === "create"
          ? t("Failed to create business project: {error}", { error: errText(e) })
          : t("Failed to save business project: {error}", { error: errText(e) }),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{mode === "create" ? t("New business project") : t("Edit business project")}</DialogTitle>
          <DialogDescription>
            {mode === "create"
              ? t(
                  "Start with an empty project and set a research goal. Attach samples at any time. Samples are shared across business projects, not copied.",
                )
              : t("Edit the name, research goal, default device or archive status.")}
          </DialogDescription>
        </DialogHeader>

        <form
          className="flex min-w-0 flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${formId}-name`}>
              {t("Name")}
              <span className="text-red-500">*</span>
            </Label>
            <Input
              id={`${formId}-name`}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("e.g. Login flow")}
              maxLength={120}
              autoFocus
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${formId}-desc`}>{t("Brief description")}</Label>
            <Input
              id={`${formId}-desc`}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={t("Describe the focus of this project in one sentence")}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${formId}-goal`}>{t("Research goal")}</Label>
            <Textarea
              id={`${formId}-goal`}
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              rows={3}
              placeholder={t(
                "e.g. Reconstruct the login request signing algorithm and verify changes to device fingerprint fields from v1.0 to v2.0",
              )}
            />
          </div>
          <div className="grid min-w-0 gap-3 sm:grid-cols-2">
            <div className="flex min-w-0 flex-col gap-1.5">
              <Label htmlFor={`${formId}-device`}>{t("Default device")}</Label>
              <DeviceSelect id={`${formId}-device`} devices={devices} value={deviceValue} onChange={setDeviceValue} />
            </div>
            {mode === "edit" && (
              <div className="flex min-w-0 flex-col gap-1.5">
                <Label htmlFor={`${formId}-status`}>{t("Status")}</Label>
                <Select value={archived ? "archived" : "active"} onValueChange={(v) => setArchived(v === "archived")}>
                  <SelectTrigger id={`${formId}-status`} className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="active">{t("Ongoing")}</SelectItem>
                    <SelectItem value="archived">{t("Archived")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>

          {mode === "create" && (
            <div className="flex min-w-0 flex-col gap-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{t("Initial research items (optional)")}</span>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {t("Selected: {count}", { count: selected.size })}
                </span>
              </div>
              {targets.length === 0 ? (
                <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-3 text-center text-xs">
                  {t("No samples yet. Create an empty project, then upload samples or import them from an emulator.")}
                </p>
              ) : (
                <>
                  {targets.length > 6 && (
                    <Input
                      value={targetQuery}
                      onChange={(e) => setTargetQuery(e.target.value)}
                      placeholder={t("Search by sample name, package name or SHA-256")}
                      aria-label={t("Search samples")}
                      className="h-8 text-xs"
                    />
                  )}
                  <div className="max-h-48 min-w-0 overflow-y-auto rounded-lg border">
                    {visibleTargets.length === 0 ? (
                      <p className="text-muted-foreground px-3 py-3 text-center text-xs">{t("No matching samples")}</p>
                    ) : (
                      visibleTargets.map((t) => {
                        const checked = selected.has(t.id);
                        const cid = `${formId}-t-${t.id}`;
                        return (
                          <label
                            key={t.id}
                            htmlFor={cid}
                            className="flex min-w-0 cursor-pointer items-center gap-2 border-b px-2.5 py-1.5 last:border-b-0 hover:bg-muted/50"
                          >
                            <Checkbox
                              id={cid}
                              checked={checked}
                              onCheckedChange={(v) =>
                                setSelected((prev) => {
                                  const next = new Set(prev);
                                  if (v === true) next.add(t.id);
                                  else next.delete(t.id);
                                  return next;
                                })
                              }
                            />
                            <span className="min-w-0 flex-1 truncate text-xs">{targetLabel(t)}</span>
                            <span className="text-muted-foreground shrink-0 font-mono text-[11px]">
                              {projectKindLabel(t.kind)} · {shortSha(t.sha256).slice(0, 8)}
                            </span>
                          </label>
                        );
                      })
                    )}
                  </div>
                  <p className="text-muted-foreground text-[11px]">
                    {t(
                      "The first sample selected becomes the primary sample. The rest are components. To mark a sample as a version, detach it and reattach it with that role.",
                    )}
                  </p>
                </>
              )}
            </div>
          )}

          <DialogFooter>
            <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
              {t("Cancel")}
            </Button>
            <Button type="submit" disabled={busy || !name.trim()}>
              {busy && <Loader2Icon className="animate-spin" />}
              {mode === "create" ? t("Create") : t("Save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Attach object
// ---------------------------------------------------------------------------

function AttachObjectDialog({
  project,
  targets,
  onOpenChange,
  onAttached,
}: {
  project: RevlabBusinessProject | null;
  targets: RevlabTarget[];
  onOpenChange: (open: boolean) => void;
  onAttached: (p: RevlabBusinessProject) => void;
}) {
  const [targetId, setTargetId] = React.useState("");
  const [role, setRole] = React.useState<RevlabProjectObjectRole>("version");
  const [versionTag, setVersionTag] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const formId = React.useId();

  const available = React.useMemo(() => {
    if (!project) return [];
    const attached = new Set(project.objects.map((o) => o.target_id));
    return targets.filter((t) => !attached.has(t.id));
  }, [project, targets]);

  const projectId = project?.id;
  const hasPrimary = project?.objects.some((o) => o.role === "primary") ?? false;
  React.useEffect(() => {
    if (!projectId) return;
    setTargetId("");
    setRole(hasPrimary ? "version" : "primary");
    setVersionTag("");
    setNotes("");
  }, [projectId, hasPrimary]);

  const submit = async () => {
    if (!project || !targetId) return;
    setBusy(true);
    try {
      const updated = await attachBusinessProjectObject(project.id, {
        target_id: targetId,
        role,
        version_tag: versionTag.trim() || undefined,
        notes: notes.trim() || undefined,
      });
      onAttached(updated);
      const target = targets.find((x) => x.id === targetId);
      toast.success(
        t("Attached “{sample}” to “{project}” as {role}", {
          sample: target ? targetLabel(target) : targetId,
          role: roleMeta(role).label,
          project: project.name,
        }),
      );
      onOpenChange(false);
    } catch (e) {
      toast.error(t("Failed to attach sample: {error}", { error: errText(e) }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={!!project} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("Attach existing sample")}</DialogTitle>
          <DialogDescription>
            {project
              ? t(
                  "Attach to “{name}”. The sample is shared, not copied. Project notes are visible only in this project.",
                  { name: project.name },
                )
              : ""}
          </DialogDescription>
        </DialogHeader>

        {available.length === 0 ? (
          <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-6 text-center text-sm">
            {t(
              "All samples are already attached. Select “Upload new sample” or “Import from emulator” on the project card.",
            )}
          </p>
        ) : (
          <form
            className="flex min-w-0 flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            <div className="flex min-w-0 flex-col gap-1.5">
              <Label htmlFor={`${formId}-target`}>
                {t("Sample")}
                <span className="text-red-500">*</span>
              </Label>
              <Select value={targetId} onValueChange={setTargetId}>
                <SelectTrigger id={`${formId}-target`} className="w-full min-w-0">
                  <SelectValue placeholder={t("Choose an unattached sample")} />
                </SelectTrigger>
                <SelectContent className="max-h-72">
                  {available.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      <span className="max-w-[16rem] truncate">{targetLabel(t)}</span>
                      <span className="text-muted-foreground font-mono text-xs">
                        {projectKindLabel(t.kind)} · {shortSha(t.sha256).slice(0, 8)}
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid min-w-0 gap-3 sm:grid-cols-2">
              <div className="flex min-w-0 flex-col gap-1.5">
                <Label htmlFor={`${formId}-role`}>{t("Sample role")}</Label>
                <Select value={role} onValueChange={(v) => setRole(v as RevlabProjectObjectRole)}>
                  <SelectTrigger id={`${formId}-role`} className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ROLE_OPTIONS.map((r) => (
                      <SelectItem key={r.value} value={r.value}>
                        {ROLE_META[r.value].label}
                        <span className="text-muted-foreground text-xs">{r.hint}</span>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex min-w-0 flex-col gap-1.5">
                <Label htmlFor={`${formId}-tag`}>{t("Version tag")}</Label>
                <Input
                  id={`${formId}-tag`}
                  value={versionTag}
                  onChange={(e) => setVersionTag(e.target.value)}
                  placeholder="v1.0 / v2.0 / arm64-so"
                  maxLength={64}
                />
                <div className="flex flex-wrap gap-1">
                  {VERSION_TAG_PRESETS.map((tag) => (
                    <button
                      key={tag}
                      type="button"
                      onClick={() => setVersionTag(tag)}
                      className={cn(
                        "rounded-md border px-1.5 py-0.5 font-mono text-[11px] transition-colors hover:bg-muted",
                        versionTag === tag && "border-indigo-500/50 bg-indigo-500/10",
                      )}
                    >
                      {tag}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor={`${formId}-notes`}>{t("Project notes")}</Label>
              <Textarea
                id={`${formId}-notes`}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={2}
                placeholder={t(
                  "Visible only in this project, e.g. staged rollout build with a new slider on the login screen",
                )}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
                {t("Cancel")}
              </Button>
              <Button type="submit" disabled={busy || !targetId}>
                {busy ? <Loader2Icon className="animate-spin" /> : <LinkIcon />}
                {t("Attach")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Generic async confirm
// ---------------------------------------------------------------------------

function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  confirmIcon,
  onOpenChange,
  onConfirm,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  confirmIcon: React.ReactNode;
  onOpenChange: (open: boolean) => void;
  /** 失败时 reject（调用方已 toast），对话框保持打开以便重试。 */
  onConfirm: () => Promise<void>;
}) {
  const [busy, setBusy] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault();
              setBusy(true);
              onConfirm()
                .then(() => onOpenChange(false))
                .catch(() => {
                  /* 已 toast，保留对话框 */
                })
                .finally(() => setBusy(false));
            }}
          >
            {busy ? <Loader2Icon className="animate-spin" /> : confirmIcon}
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// ---------------------------------------------------------------------------
// Version diff + symbol inheritance (R08/R11)
// ---------------------------------------------------------------------------

function candidateText(c: DiffCandidate): string {
  return [c.role ? roleMeta(c.role).label : undefined, c.versionTag, c.label].filter(Boolean).join(" · ");
}

/** 默认基准 = 主样本或第一个对象，目标 = 下一个不同对象。 */
function defaultPair(candidates: DiffCandidate[]): [string, string] {
  const base = candidates.find((c) => c.role === "primary") ?? candidates[0];
  const head = candidates.find((c) => c.id !== base?.id);
  return [base?.id ?? "", head?.id ?? ""];
}

function DiffDialog({ context, onOpenChange }: { context: DiffContext | null; onOpenChange: (open: boolean) => void }) {
  const [baseId, setBaseId] = React.useState("");
  const [headId, setHeadId] = React.useState("");
  const [diff, setDiff] = React.useState<RevlabTargetDiff | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [inheriting, setInheriting] = React.useState(false);
  const [tab, setTab] = React.useState("added");
  // 切换基准/目标或关闭对话框后，丢弃仍在途的旧请求结果。
  const requestSeq = React.useRef(0);

  React.useEffect(() => {
    requestSeq.current += 1;
    if (!context) return;
    const [b, h] = defaultPair(context.candidates);
    setBaseId(b);
    setHeadId(h);
    setDiff(null);
    setError(null);
    setTab("added");
  }, [context]);

  const runDiff = React.useCallback(async () => {
    if (!context || !baseId || !headId || baseId === headId) return;
    const seq = ++requestSeq.current;
    setLoading(true);
    setError(null);
    try {
      const res = await diffTargets(context.projectId, baseId, headId);
      if (seq === requestSeq.current) setDiff(res);
    } catch (e) {
      if (seq === requestSeq.current) {
        setDiff(null);
        setError(errText(e));
      }
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [context, baseId, headId]);

  const pickBase = (v: string) => {
    requestSeq.current += 1;
    setLoading(false);
    setBaseId(v);
    setDiff(null);
    setError(null);
  };
  const pickHead = (v: string) => {
    requestSeq.current += 1;
    setLoading(false);
    setHeadId(v);
    setDiff(null);
    setError(null);
  };
  const swap = () => {
    requestSeq.current += 1;
    setLoading(false);
    setBaseId(headId);
    setHeadId(baseId);
    setDiff(null);
    setError(null);
  };

  const inherit = async () => {
    if (!diff) return;
    setInheriting(true);
    try {
      // 方向：把 base 上的语义符号映射写入 head；head 上 reviewed=true 的映射由服务端保护跳过。
      const r = await inheritSymbols(diff.head.id, diff.base.id);
      toast.success(
        t("Symbol mappings inherited by “{name}”: {count} · Manually reviewed mappings skipped: {skipped}", {
          count: r.inherited,
          name: diff.head.label,
          skipped: r.skipped_reviewed,
        }),
      );
      await runDiff();
    } catch (e) {
      toast.error(t("Failed to inherit symbols: {error}", { error: errText(e) }));
    } finally {
      setInheriting(false);
    }
  };

  const candidates: DiffCandidate[] = context ? context.candidates : [];
  const sameSelection = !!baseId && baseId === headId;
  const s = diff?.summary;
  const addedNodes = diff?.added_nodes ?? [];
  const removedNodes = diff?.removed_nodes ?? [];
  const changedNodes = diff?.changed_nodes ?? [];
  const addedSinks = diff?.added_sinks ?? [];
  const removedSinks = diff?.removed_sinks ?? [];
  const addedFlows = diff?.added_flows ?? [];
  const removedFlows = diff?.removed_flows ?? [];

  return (
    <Dialog open={!!context} onOpenChange={(o) => !inheriting && onOpenChange(o)}>
      <DialogContent className="sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle className="flex min-w-0 items-center gap-2">
            <GitCompareArrowsIcon className="size-4 shrink-0" />
            <span className="truncate">{t("Version comparison · {title}", { title: context?.title ?? "" })}</span>
          </DialogTitle>
          <DialogDescription>
            {t(
              "Compare call graph nodes, sensitive sinks and functional flows between two samples. The target version can inherit symbol mappings from the base version.",
            )}
          </DialogDescription>
        </DialogHeader>

        <div className="grid min-w-0 items-end gap-2 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto]">
          <div className="flex min-w-0 flex-col gap-1.5">
            <Label>{t("Base version")}</Label>
            <Select value={baseId} onValueChange={pickBase}>
              <SelectTrigger className="w-full min-w-0">
                <SelectValue placeholder={t("Select base version")} />
              </SelectTrigger>
              <SelectContent className="max-h-72">
                {candidates.map((c) => (
                  <SelectItem key={c.id} value={c.id}>
                    <span className="max-w-[20rem] truncate">{candidateText(c)}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button
            type="button"
            size="icon"
            variant="ghost"
            className="size-8 justify-self-center"
            title={t("Swap base and target")}
            aria-label={t("Swap base and target")}
            onClick={swap}
          >
            <GitCompareArrowsIcon className="size-4" />
          </Button>
          <div className="flex min-w-0 flex-col gap-1.5">
            <Label>{t("Target version (head)")}</Label>
            <Select value={headId} onValueChange={pickHead}>
              <SelectTrigger className="w-full min-w-0">
                <SelectValue placeholder={t("Select target version")} />
              </SelectTrigger>
              <SelectContent className="max-h-72">
                {candidates.map((c) => (
                  <SelectItem key={c.id} value={c.id}>
                    <span className="max-w-[20rem] truncate">{candidateText(c)}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button
            type="button"
            disabled={!baseId || !headId || sameSelection || loading}
            onClick={() => void runDiff()}
          >
            {loading ? <Loader2Icon className="animate-spin" /> : <GitCompareArrowsIcon />}
            {t("Start comparison")}
          </Button>
        </div>
        {sameSelection && (
          <p className="text-xs text-amber-700 dark:text-amber-300">
            {t("Base and target must be different samples.")}
          </p>
        )}

        {error && (
          <p className="rounded-lg border border-red-500/30 bg-red-500/5 px-3 py-2 text-xs text-red-700 break-words dark:text-red-300">
            {t("Comparison failed: {error}", { error })}
          </p>
        )}

        {!diff && !error && !loading && (
          <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-6 text-center text-xs">
            {t("Select the base and target versions, then click “Start comparison”.")}
          </p>
        )}
        {loading && !diff && (
          <div className="text-muted-foreground flex items-center justify-center gap-2 py-6 text-sm">
            <Loader2Icon className="size-4 animate-spin" />
            {t("Comparing…")}
          </div>
        )}

        {diff && s && (
          <div className={cn("flex min-w-0 flex-col gap-3", loading && "opacity-60")}>
            <div className="grid min-w-0 gap-2 sm:grid-cols-2">
              <DiffSideCard tag={t("Base")} side={diff.base} />
              <DiffSideCard tag={t("Target")} side={diff.head} />
            </div>

            {s.same_sha256 && (
              <p className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                {t(
                  "Both samples have the same SHA-256 hash. The files are identical; only the analysis results differ.",
                )}
              </p>
            )}

            <div className="grid min-w-0 grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label="SHA-256" value={s.same_sha256 ? t("Same") : t("Different")} />
              <Stat label={t("Common nodes")} value={s.common_nodes} />
              <Stat label={t("Added nodes")} value={s.added_nodes} tone="add" />
              <Stat label={t("Removed nodes")} value={s.removed_nodes} tone="remove" />
              <Stat label={t("Changed nodes")} value={s.changed_nodes} tone="change" />
              <Stat label={t("Sensitive sinks")} value={`+${s.added_sinks} / −${s.removed_sinks}`} />
              <Stat label={t("Functional flows")} value={`+${addedFlows.length} / −${removedFlows.length}`} />
              <Stat
                label={t("Inheritable / protected symbols")}
                value={`${s.inheritable_syms} / ${s.protected_reviewed}`}
              />
            </div>

            <div className="flex min-w-0 flex-col gap-2 rounded-lg border border-indigo-500/30 bg-indigo-500/5 p-3 sm:flex-row sm:items-center">
              <div className="min-w-0 flex-1 text-xs">
                <div className="flex items-center gap-1.5 font-medium">
                  <ShieldCheckIcon className="size-3.5 shrink-0 text-indigo-600 dark:text-indigo-300" />
                  {t("Symbol inheritance")}
                </div>
                <p className="text-muted-foreground mt-0.5">
                  {t(
                    "Base symbol mappings available to inherit: {count}. Manually reviewed target mappings that will not be overwritten: {protected}.",
                    { count: s.inheritable_syms, protected: s.protected_reviewed },
                  )}
                </p>
              </div>
              <Button
                size="sm"
                className="shrink-0"
                disabled={inheriting || loading || s.inheritable_syms === 0}
                title={s.inheritable_syms === 0 ? t("No symbol mappings to inherit from the base version") : undefined}
                onClick={() => void inherit()}
              >
                {inheriting ? <Loader2Icon className="animate-spin" /> : <WandSparklesIcon />}
                {t("Inherit base symbol mappings in the target (keep manually reviewed mappings)")}
              </Button>
            </div>

            <Tabs value={tab} onValueChange={setTab} className="min-w-0">
              <div className="max-w-full overflow-x-auto">
                <TabsList>
                  <TabsTrigger value="added">
                    {t("Added nodes")} {addedNodes.length}
                  </TabsTrigger>
                  <TabsTrigger value="removed">
                    {t("Removed nodes")} {removedNodes.length}
                  </TabsTrigger>
                  <TabsTrigger value="changed">
                    {t("Changed nodes")} {changedNodes.length}
                  </TabsTrigger>
                  <TabsTrigger value="sinks">
                    {t("Sensitive sinks")} {addedSinks.length + removedSinks.length}
                  </TabsTrigger>
                  <TabsTrigger value="flows">
                    {t("Functional flows")} {addedFlows.length + removedFlows.length}
                  </TabsTrigger>
                </TabsList>
              </div>
              <TabsContent value="added">
                <NodeList items={addedNodes} tone="add" empty={t("No nodes added in the target version")} />
              </TabsContent>
              <TabsContent value="removed">
                <NodeList items={removedNodes} tone="remove" empty={t("No nodes removed in the target version")} />
              </TabsContent>
              <TabsContent value="changed">
                <NodeList items={changedNodes} tone="change" empty={t("No changed nodes")} />
              </TabsContent>
              <TabsContent value="sinks">
                <div className="grid min-w-0 gap-3 md:grid-cols-2">
                  <div className="min-w-0">
                    <ColumnTitle tone="add">{t("Added sinks")}</ColumnTitle>
                    <NodeList items={addedSinks} tone="add" empty={t("No sensitive behaviors added")} />
                  </div>
                  <div className="min-w-0">
                    <ColumnTitle tone="remove">{t("Removed sinks")}</ColumnTitle>
                    <NodeList items={removedSinks} tone="remove" empty={t("No sensitive behaviors removed")} />
                  </div>
                </div>
              </TabsContent>
              <TabsContent value="flows">
                <div className="grid min-w-0 gap-3 md:grid-cols-2">
                  <div className="min-w-0">
                    <ColumnTitle tone="add">{t("Added flows")}</ColumnTitle>
                    <FlowList items={addedFlows} tone="add" empty={t("No functional flows added")} />
                  </div>
                  <div className="min-w-0">
                    <ColumnTitle tone="remove">{t("Removed flows")}</ColumnTitle>
                    <FlowList items={removedFlows} tone="remove" empty={t("No functional flows removed")} />
                  </div>
                </div>
              </TabsContent>
            </Tabs>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

type Tone = "add" | "remove" | "change";

const TONE_TEXT: Record<Tone, string> = {
  add: "text-emerald-700 dark:text-emerald-300",
  remove: "text-red-700 dark:text-red-300",
  change: "text-amber-700 dark:text-amber-300",
};

const TONE_MARK: Record<Tone, string> = { add: "+", remove: "−", change: "~" };

function DiffSideCard({ tag, side }: { tag: string; side: RevlabTargetDiff["base"] }) {
  return (
    <div className="min-w-0 rounded-lg border px-3 py-2 text-xs">
      <div className="flex min-w-0 items-center gap-1.5">
        <Badge variant="outline" className="h-5 shrink-0 px-1.5 text-[11px]">
          {tag}
        </Badge>
        <span className="truncate font-medium" title={side.label}>
          {side.label || side.id}
        </span>
        {side.is_packed && (
          <Badge className="h-5 shrink-0 bg-amber-500/15 px-1.5 text-[11px] text-amber-700 dark:text-amber-300">
            {t("Packed binary")}
          </Badge>
        )}
      </div>
      <div className="text-muted-foreground mt-1 flex flex-wrap gap-x-2 gap-y-0.5 text-[11px]">
        {present(side.kind) && <span className="font-mono">{projectKindLabel(side.kind as RevlabTarget["kind"])}</span>}
        {present(side.platform) && <span className="font-mono">{side.platform}</span>}
        <span className="font-mono" title={side.sha256}>
          sha256:{shortSha(side.sha256)}
        </span>
        <span className="tabular-nums">
          {t("Nodes: {nodes} · Edges: {edges} · Flows: {flows} · Symbol mappings: {symbols}", {
            nodes: side.node_count,
            edges: side.edge_count,
            flows: side.flow_count,
            symbols: side.symbol_maps,
          })}
        </span>
      </div>
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: React.ReactNode; tone?: Tone }) {
  return (
    <div className="min-w-0 rounded-lg bg-muted/50 px-2.5 py-2">
      <div className="text-muted-foreground truncate text-[11px]">{label}</div>
      <div className={cn("truncate text-sm font-semibold tabular-nums", tone && TONE_TEXT[tone])}>{value}</div>
    </div>
  );
}

function ColumnTitle({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return <div className={cn("mb-1.5 text-xs font-medium", TONE_TEXT[tone])}>{children}</div>;
}

function NodeList({ items, tone, empty }: { items: RevlabDiffNodeItem[]; tone: Tone; empty: string }) {
  if (items.length === 0) {
    return (
      <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-4 text-center text-xs">{empty}</p>
    );
  }
  const shown = items.slice(0, DIFF_LIST_LIMIT);
  return (
    <div className="max-h-80 min-w-0 overflow-y-auto rounded-lg border">
      <ul className="divide-y">
        {shown.map((n) => {
          const semantic = present(n.semantic_name);
          return (
            <li key={`${n.id}-${n.change ?? ""}`} className="flex min-w-0 items-start gap-2 px-2.5 py-1.5 text-xs">
              <span className={cn("w-3 shrink-0 font-mono font-semibold", TONE_TEXT[tone])}>{TONE_MARK[tone]}</span>
              <div className="min-w-0 flex-1">
                <div className="truncate font-medium" title={semantic ?? n.name}>
                  {semantic ?? n.name}
                </div>
                {semantic && semantic !== n.name && (
                  <div className="text-muted-foreground truncate font-mono text-[11px]" title={n.name}>
                    {n.name}
                  </div>
                )}
                {present(n.change) && (
                  <div className="mt-0.5 break-words text-[11px] text-amber-700 dark:text-amber-300">{n.change}</div>
                )}
              </div>
              <div className="flex shrink-0 flex-wrap justify-end gap-1">
                {present(n.behavior) && (
                  <Badge className="h-5 bg-red-500/10 px-1.5 text-[11px] text-red-700 dark:text-red-300">
                    {n.behavior}
                  </Badge>
                )}
                {present(n.layer) && (
                  <Badge variant="secondary" className="h-5 px-1.5 text-[11px]">
                    {n.layer}
                  </Badge>
                )}
                {present(n.lang) && (
                  <Badge variant="outline" className="h-5 px-1.5 font-mono text-[11px]">
                    {n.lang}
                  </Badge>
                )}
                {present(n.addr) && <span className="text-muted-foreground font-mono text-[11px]">{n.addr}</span>}
              </div>
            </li>
          );
        })}
      </ul>
      {items.length > shown.length && (
        <p className="text-muted-foreground border-t px-3 py-1.5 text-center text-[11px]">
          {t("Showing only the first {limit} of {total} items", { limit: DIFF_LIST_LIMIT, total: items.length })}
        </p>
      )}
    </div>
  );
}

function FlowList({ items: rawItems, tone, empty }: { items: string[]; tone: Tone; empty: string }) {
  // 同名链路在列表里重复显示没有信息量，去重后也能直接用文本做 key。
  const items = [...new Set(rawItems)];
  if (items.length === 0) {
    return (
      <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-4 text-center text-xs">{empty}</p>
    );
  }
  return (
    <div className="max-h-80 min-w-0 overflow-y-auto rounded-lg border">
      <ul className="divide-y">
        {items.slice(0, DIFF_LIST_LIMIT).map((f) => (
          <li key={f} className="flex min-w-0 items-start gap-2 px-2.5 py-1.5 text-xs">
            <span className={cn("w-3 shrink-0 font-mono font-semibold", TONE_TEXT[tone])}>{TONE_MARK[tone]}</span>
            <span className="min-w-0 flex-1 break-words">{f}</span>
          </li>
        ))}
      </ul>
      {items.length > DIFF_LIST_LIMIT && (
        <p className="text-muted-foreground border-t px-3 py-1.5 text-center text-[11px]">
          {t("Showing only the first {limit} of {total} items", { limit: DIFF_LIST_LIMIT, total: items.length })}
        </p>
      )}
    </div>
  );
}
