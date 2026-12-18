import type { Finding, FindingStatus, ScannerType, ScanStatus, Severity, TargetSource } from "../types/models";

export function formatWhen(value: string | null): string {
  if (!value) return "—";
  return new Intl.DateTimeFormat("ru-RU", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
}

/** Compact table timestamp: 19.12.2026, 01:17 */
export function formatWhenCompact(value: string | null): { date: string; time: string } {
  if (!value) return { date: "—", time: "" };
  const d = new Date(value);
  const date = new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  }).format(d);
  const time = new Intl.DateTimeFormat("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
  }).format(d);
  return { date, time };
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} мс`;
  return `${(ms / 1000).toFixed(1)} с`;
}

export function formatScore(score: number | null): string {
  if (score === null) return "—";
  return score.toFixed(0);
}

export function formatCvss(score: number | null | undefined): string | null {
  if (score === null || score === undefined || Number.isNaN(score)) return null;
  return score.toFixed(1);
}

export function locationLabel(finding: Finding): string {
  if (finding.packageName) {
    const pkg = `${finding.packageName}@${finding.packageVersion || "?"}`.replace(/@\?$/, "");
    return finding.filePath ? `${finding.filePath} · ${pkg}` : pkg;
  }
  if (finding.lineNumber > 0) {
    return `${finding.filePath}:${finding.lineNumber}`;
  }
  return finding.filePath;
}

export function scannerLabel(scannerType: ScannerType | string | undefined): string {
  switch (scannerType) {
    case "IAC":
      return "IaC";
    case "FULL":
      return "Полный аудит";
    case "SAST":
      return "SAST";
    case "SCA":
    default:
      return "SCA";
  }
}

export function reportTitle(scannerType: ScannerType | string | undefined): string {
  switch (scannerType) {
    case "IAC":
      return "IaC-отчёт";
    case "FULL":
      return "Полный аудит";
    case "SAST":
      return "SAST-отчёт";
    case "SCA":
    default:
      return "SCA-отчёт";
  }
}

export function findingModule(finding: Finding): "SCA" | "IAC" | "SAST" {
  if (finding.category === "Зависимости" || finding.packageName) return "SCA";
  if (finding.category === "IaC / Конфиги" || finding.ruleId.startsWith("IAC-")) return "IAC";
  return "SAST";
}

export function remediationText(finding: Finding): string {
  const snippet = finding.fixedCodeSnippet.trim();
  if (snippet.startsWith("npm install ")) {
    return snippet;
  }
  if (finding.packageName && finding.fixedVersion) {
    return `npm install ${finding.packageName}@${finding.fixedVersion}`;
  }
  if (snippet) return snippet;
  return finding.remediationAdvice.trim();
}

export function severityLabel(severity: Severity): string {
  switch (severity) {
    case "CRITICAL":
      return "CRITICAL";
    case "HIGH":
      return "HIGH";
    case "MEDIUM":
      return "MEDIUM";
    case "LOW":
      return "LOW";
  }
}

export function statusLabel(status: FindingStatus | ScanStatus): string {
  switch (status) {
    case "OPEN":
      return "Открыта";
    case "RESOLVED":
      return "Исправлена";
    case "FALSE_POSITIVE":
      return "Ложное срабатывание";
    case "PENDING":
      return "В очереди";
    case "RUNNING":
      return "Выполняется";
    case "COMPLETED":
      return "Завершён";
    case "FAILED":
      return "Ошибка";
  }
}

export function targetLabel(source: TargetSource): string {
  switch (source) {
    case "CUSTOM_CODE":
      return "Файлы";
    case "GIT_REPO":
      return "Git";
    case "LOCKFILE":
      return "Lock-файл";
  }
}

export function cx(...parts: Array<string | false | undefined>): string {
  return parts.filter((part): part is string => Boolean(part)).join(" ");
}
