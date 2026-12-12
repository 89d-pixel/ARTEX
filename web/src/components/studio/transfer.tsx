"use client";

import { useState } from "react";

import { Archive, Download, FolderPlus, Import, Library } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";

import type { Notebook, Project } from "./model";
import { decodeSnapshot, encodeSnapshot } from "./snapshot";

const preview = process.env.NEXT_PUBLIC_MOCK === "1";

function example(): Project {
  return decodeSnapshot(
    encodeSnapshot({
      id: "example",
      title: "示例 · 离线阅读器",
      lines: [
        {
          id: "sync",
          title: "收藏同步 · 版本对照",
          entries: [
            {
              id: "a",
              title: "建立 v1.4 对照组",
              body: "离线收藏三篇文章，重启后列表中仍有三篇。两次实验均使用相同测试账号。",
              source: "baseline/REPORT.md",
              kind: "fact",
              createdAt: "2026-12-10T01:10:00Z",
            },
            {
              id: "b",
              title: "列表数量与日志不一致",
              body: "v1.5 同步完成后，界面显示两篇，导出的清单有三条。尚不能判断是否丢失记录。",
              source: "v1.5/REPORT.md",
              kind: "conflict",
              createdAt: "2026-12-10T01:20:00Z",
            },
            {
              id: "c",
              title: "可能与筛选条件有关",
              body: "界面保留了上次选择的分类，清单则包含所有分类。",
              source: "",
              kind: "hypothesis",
              createdAt: "2026-12-10T01:25:00Z",
            },
            {
              id: "d",
              title: "复核全部分类与收藏清单",
              body: "取消筛选后对比两版展示的文章编号。",
              source: "",
              kind: "todo",
              createdAt: "2026-12-10T01:30:00Z",
            },
            {
              id: "e",
              title: "第一轮交接",
              body: "已完成基线，保留两份同名报告。待核实筛选差异，暂不认定数据丢失。",
              source: "notes/session-01.md",
              kind: "checkpoint",
              createdAt: "2026-12-10T01:35:00Z",
            },
          ],
        },
        {
          id: "index",
          title: "目录与材料核对",
          entries: [
            {
              id: "f",
              title: "核对两版文档的来源",
              body: "两份 REPORT.md 分别属于 baseline 和 v1.5。",
              source: "notes/index.md",
              kind: "fact",
              createdAt: "2026-12-10T01:12:00Z",
            },
          ],
        },
      ],
    }),
  );
}

type Props = { book: Notebook; update: (book: Notebook) => void };

export function Transfer({ book, update }: Props) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState<Project>();
  const [reading, setReading] = useState(false);
  const [error, setError] = useState("");
  const current = book.projects.find((item) => item.id === book.projectId);

  function save() {
    if (!current) return;
    setError("");
    try {
      const url = URL.createObjectURL(new Blob([encodeSnapshot(current)], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.download = "ARTEX-" + new Date().toISOString().replace(/[:.]/g, "-") + ".json";
      anchor.href = url;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e) {
      setError(e instanceof Error ? e.message : "导出失败");
    }
  }

  async function load(file: File) {
    setPending(undefined);
    setError("");
    setReading(true);
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error("快照不能超过 2 MiB。");
      const project = decodeSnapshot(await file.text());
      if (!project.title.trim() || !project.lines.length) throw new Error("缺少项目名称或研究线。");
      setPending(project);
    } catch (e) {
      setError(e instanceof Error ? e.message : "不能读取快照");
    } finally {
      setReading(false);
    }
  }

  function add(project: Project) {
    const titles = new Set(book.projects.map((item) => item.title));
    let title = project.title;
    for (let n = 2; titles.has(title); n++) title = project.title + " (" + n + ")";
    update({ projects: [...book.projects, { ...project, title }], projectId: project.id, lineId: project.lines[0].id });
    setOpen(false);
    setPending(undefined);
  }

  return (
    <div className="flex flex-wrap items-center gap-1">
      {preview && !current && (
        <Button type="button" size="sm" onClick={() => add(example())}>
          <Library />
          打开示例
        </Button>
      )}
      <Dialog
        open={open}
        onOpenChange={(value) => {
          if (!reading) {
            setOpen(value);
            setPending(undefined);
            setError("");
          }
        }}
      >
        <DialogTrigger asChild>
          <Button type="button" variant="outline" size="sm">
            <Archive />
            项目快照
          </Button>
        </DialogTrigger>
        <DialogContent className="max-h-[90dvh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>项目快照</DialogTitle>
            <DialogDescription>
              本地 JSON · 上限 2 MiB。笔记和引用路径为明文，不含原文件和样本绑定。分享前请核对内容。
            </DialogDescription>
          </DialogHeader>
          {current && (
            <div className="flex items-center justify-between gap-3 border-b pb-4">
              <span className="truncate font-medium text-sm">{current.title}</span>
              <Button type="button" onClick={save} variant="outline" size="sm">
                <Download />
                导出副本
              </Button>
            </div>
          )}
          <label className="flex min-w-0 flex-col gap-2 text-sm">
            <span className="flex items-center gap-2 font-medium">
              <Import className="size-4" />
              导入快照
            </span>
            <input
              className="min-w-0 max-w-full text-sm file:mr-3 file:cursor-pointer file:rounded-md file:bg-muted file:px-3 file:py-2"
              type="file"
              accept=".json,application/json"
              disabled={reading}
              onChange={(event) => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = "";
                if (file) void load(file);
              }}
            />
          </label>
          {pending && (
            <div className="space-y-3">
              <p className="text-sm break-all">
                {pending.title} · {pending.lines.length} 条研究线 ·{" "}
                {pending.lines.reduce((n, line) => n + line.entries.length, 0)} 条记录
              </p>
              <Button type="button" onClick={() => add(pending)}>
                <FolderPlus />
                导入为新项目
              </Button>
            </div>
          )}
          {error && (
            <p role="alert" className="text-destructive text-sm">
              {error}
            </p>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
