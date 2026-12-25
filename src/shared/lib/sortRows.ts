/// A sorted copy of `rows`. Rows with nothing to compare (null or "") go last in
/// both directions, and `first` rows (pinned ones) stay on top whatever the order.
export function sortRows<T>(
  rows: T[],
  value: (row: T) => string | number | null,
  desc: boolean,
  first: (row: T) => boolean = () => false,
): T[] {
  const order = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  return rows
    .map((row) => ({ row, top: first(row), v: value(row) }))
    .sort((a, b) => {
      if (a.top !== b.top) return a.top ? -1 : 1;
      const none = (v: string | number | null) => v === null || v === "";
      if (none(a.v) || none(b.v)) return Number(none(a.v)) - Number(none(b.v));
      const d = typeof a.v === "number" ? a.v - (b.v as number) : order.compare(a.v as string, b.v as string);
      return desc ? -d : d;
    })
    .map((x) => x.row);
}

export type ColumnSort<K extends string> = { key: K; desc: boolean };

/// Ascending, then descending, then back to the default order.
export function nextSort<K extends string>(cur: ColumnSort<K> | null, key: K): ColumnSort<K> | null {
  if (cur?.key !== key) return { key, desc: false };
  return cur.desc ? null : { key, desc: true };
}
