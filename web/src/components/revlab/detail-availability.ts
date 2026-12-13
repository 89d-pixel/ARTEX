// A summary row is not necessarily an expandable detail.
export function hasDetailRows(...groups: unknown[]): boolean {
  return groups.some(
    (group) => Array.isArray(group) && group.some((item) => typeof item === "string" && item.trim().length > 0),
  );
}

export function summarizeDetails<T>(input: T[] | undefined, hasDetails: (item: T) => boolean, limit = 50) {
  const rows = Array.isArray(input) ? input : [];
  const shown = rows
    .slice(0, limit)
    .map((item, index) => ({ item, index, readable: item != null && hasDetails(item) }));
  const readable = shown.filter((row) => row.readable).length;
  return { shown, readable, total: rows.length, omitted: rows.length - shown.length };
}

export function progressCounts(completed: unknown, total: unknown) {
  if (
    typeof completed !== "number" ||
    typeof total !== "number" ||
    !Number.isSafeInteger(completed) ||
    !Number.isSafeInteger(total) ||
    completed < 0 ||
    total <= 0 ||
    completed > total
  )
    return null;
  return { completed, total };
}
