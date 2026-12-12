"use client";

import { Suspense, useEffect, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowRightIcon, BinaryIcon } from "lucide-react";

import { listTargets } from "@/components/revlab/api";
import { targetLabel } from "@/components/revlab/device-meta";
import { Studio } from "@/components/studio/studio";
import { Button } from "@/components/ui/button";

function ResearchStudio() {
  const id = useSearchParams().get("target");
  const [selection, setSelection] = useState<{ id: string; name?: string }>();
  useEffect(() => {
    if (!id) return;
    let disposed = false;
    void listTargets()
      .then((targets) => {
        const target = targets.find((item) => item.id === id);
        if (!disposed) setSelection({ id, name: target && targetLabel(target) });
      })
      .catch(() => {
        if (!disposed) setSelection({ id });
      });
    return () => {
      disposed = true;
    };
  }, [id]);
  const selected = selection?.id === id ? selection : undefined;
  const revlabHref = selected?.name
    ? `/function/revlab?view=workspace&project=${encodeURIComponent(selected.id)}&sub=research`
    : "/function/revlab";

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs">
        <div className="flex min-w-0 items-center gap-2 text-muted-foreground">
          <BinaryIcon className="size-4 shrink-0 text-indigo-500" />
          <span className="truncate">
            离线研究笔记草稿本（导出 JSON 后可在 RevLab 项目的「研究线与证据目录」一键导入服务端持久化）
          </span>
        </div>
        <Button asChild size="sm" variant="outline" className="h-7 shrink-0 text-xs">
          <Link href={revlabHref}>
            {selected?.name ? `回到「${selected.name}」主工作台` : "进入 RevLab 逆向主工作台"}
            <ArrowRightIcon className="size-3.5" />
          </Link>
        </Button>
      </div>
      {selected && !selected.name && (
        <p role="status" className="text-sm text-amber-700 dark:text-amber-400">
          无法确认样本，当前笔记不会自动关联。
        </p>
      )}
      <Studio targetId={selected?.name ? selected.id : undefined} targetName={selected?.name} />
    </div>
  );
}

export default function StudioPage() {
  return (
    <Suspense fallback={null}>
      <ResearchStudio />
    </Suspense>
  );
}
