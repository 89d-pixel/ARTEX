import { toast } from "sonner";

import { t } from "@/i18n";

export function notifyPause(message: string, results: ReadonlyArray<{ id: string; cleanup_warning?: string }>) {
  const pending = results.filter((item) => item.cleanup_warning);
  if (!pending.length) {
    toast.success(message);
    return;
  }
  const ids = pending.slice(0, 5).map((item) => "#" + item.id);
  if (pending.length > ids.length) ids.push("+" + (pending.length - ids.length));
  toast.warning(message, {
    description: t("Background processes may still be running for {tasks}. Check them before resuming.", { tasks: ids.join(", ") }),
    duration: 12000,
  });
}
