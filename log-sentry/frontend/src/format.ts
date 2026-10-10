export const fmtTime = (iso: string) =>
  new Date(iso).toISOString().replace("T", " ").replace(/\.\d+Z$/, "").replace("Z", "") + " UTC";

export const fmtShort = (iso: string) => new Date(iso).toISOString().slice(5, 16).replace("T", " ");

export const fmtHour = (iso: string) => new Date(iso).toISOString().slice(11, 16);

export const fmtNum = (n: number) => n.toLocaleString("en-US");

export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
