const dtf = new Intl.DateTimeFormat("ko-KR", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

export function fmtDate(v: string | null | undefined): string {
  return v ? dtf.format(new Date(v)) : "—";
}

const rtf = new Intl.RelativeTimeFormat("ko", { numeric: "auto" });

export function fmtRelative(v: string | null | undefined, now = Date.now()): string {
  if (!v) return "—";
  const diff = (new Date(v).getTime() - now) / 1000;
  const abs = Math.abs(diff);
  if (abs < 60) return rtf.format(Math.round(diff), "second");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  return rtf.format(Math.round(diff / 86400), "day");
}

export function fmtDuration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start) return "—";
  const s = Math.max(0, Math.round(((end ? new Date(end).getTime() : Date.now()) - new Date(start).getTime()) / 1000));
  if (s < 60) return `${s}초`;
  if (s < 3600) return `${Math.floor(s / 60)}분 ${s % 60}초`;
  return `${Math.floor(s / 3600)}시간 ${Math.floor((s % 3600) / 60)}분`;
}

export function daysUntil(v: string | null | undefined): number | null {
  if (!v) return null;
  return Math.floor((new Date(v).getTime() - Date.now()) / 86_400_000);
}
