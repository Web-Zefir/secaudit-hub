import fontkit from "@pdf-lib/fontkit";
import { PDFDocument, rgb, type PDFFont, type PDFPage, type RGB } from "pdf-lib";
import type { Finding, Project, ScanJob } from "../types/models";
import {
  findingModule,
  formatCvss,
  formatDuration,
  formatWhen,
  locationLabel,
  remediationText,
  reportTitle,
  scannerLabel,
  statusLabel,
  targetLabel,
} from "./format";
import regularUrl from "../assets/fonts/NotoSans-Regular.ttf?url";
import boldUrl from "../assets/fonts/NotoSans-Bold.ttf?url";

const PAGE_W = 595;
const PAGE_H = 842;
const MARGIN = 48;
const CONTENT_W = PAGE_W - MARGIN * 2;

async function loadFont(url: string): Promise<ArrayBuffer> {
  const response = await fetch(url);
  if (!response.ok) throw new Error("Не удалось загрузить шрифт для PDF");
  return response.arrayBuffer();
}

function wrap(font: PDFFont, text: string, size: number, width: number): string[] {
  const normalized = text.replace(/\s+/g, " ").trim();
  if (!normalized) return [];
  const words = normalized.split(" ");
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    const next = current ? `${current} ${word}` : word;
    if (font.widthOfTextAtSize(next, size) <= width) {
      current = next;
      continue;
    }
    if (current) lines.push(current);
    if (font.widthOfTextAtSize(word, size) <= width) {
      current = word;
    } else {
      let chunk = "";
      for (const ch of word) {
        const probe = chunk + ch;
        if (font.widthOfTextAtSize(probe, size) <= width) chunk = probe;
        else {
          if (chunk) lines.push(chunk);
          chunk = ch;
        }
      }
      current = chunk;
    }
  }
  if (current) lines.push(current);
  return lines;
}

function byModule(findings: Finding[]) {
  return {
    SCA: findings.filter((f) => findingModule(f) === "SCA"),
    IAC: findings.filter((f) => findingModule(f) === "IAC"),
    SAST: findings.filter((f) => findingModule(f) === "SAST"),
  };
}

export async function exportPDF(scan: ScanJob, findings: Finding[], project: Project | null): Promise<void> {
  const [regularBytes, boldBytes] = await Promise.all([loadFont(regularUrl), loadFont(boldUrl)]);
  const pdf = await PDFDocument.create();
  pdf.registerFontkit(fontkit);
  const regular = await pdf.embedFont(regularBytes);
  const bold = await pdf.embedFont(boldBytes);
  const ink = rgb(0.12, 0.14, 0.18);
  const line = rgb(0.78, 0.8, 0.84);
  const muted = rgb(0.45, 0.48, 0.55);

  let page = pdf.addPage([PAGE_W, PAGE_H]);
  let y = PAGE_H - MARGIN;

  const ensure = (need: number): PDFPage => {
    if (y - need < MARGIN) {
      page = pdf.addPage([PAGE_W, PAGE_H]);
      y = PAGE_H - MARGIN;
    }
    return page;
  };

  const write = (font: PDFFont, size: number, text: string, color: RGB = ink) => {
    const rows = wrap(font, text, size, CONTENT_W);
    for (const row of rows) {
      ensure(size + 4);
      page.drawText(row, { x: MARGIN, y: y - size, size, font, color });
      y -= size + 4;
    }
  };

  const kind = scannerLabel(scan.scannerType);
  write(bold, 16, "SECa");
  write(regular, 11, `Официальный отчёт · ${reportTitle(scan.scannerType)}`);
  y -= 6;
  page.drawLine({ start: { x: MARGIN, y }, end: { x: PAGE_W - MARGIN, y }, thickness: 1, color: line });
  y -= 14;

  write(bold, 12, "Сводка (Summary)");
  const started = scan.finishedAt || scan.startedAt || scan.createdAt;
  for (const row of [
    `Тип: ${kind} (${scan.scannerType})`,
    scan.language ? `Язык SAST: ${scan.language}` : "",
    `Проект: ${project?.name ?? "—"}`,
    `Источник: ${targetLabel(scan.targetSource)} · ${scan.targetRef || "—"}`,
    `Дата: ${formatWhen(started)} · ${formatDuration(scan.durationMs)}`,
    `Security Score: ${scan.securityScore} · статус ${statusLabel(scan.status)}`,
    `Всего находок: ${findings.length}`,
    `CRITICAL ${scan.criticalCount} · HIGH ${scan.highCount} · MEDIUM ${scan.mediumCount} · LOW ${scan.lowCount}`,
    scan.errorMessage ? `Примечания: ${scan.errorMessage}` : "",
  ].filter(Boolean)) {
    write(regular, 10, row);
  }

  y -= 8;
  write(bold, 11, "Диаграмма по severity");
  const sevPairs: Array<[string, number, RGB]> = [
    ["CRITICAL", scan.criticalCount, rgb(0.85, 0.25, 0.28)],
    ["HIGH", scan.highCount, rgb(0.9, 0.45, 0.2)],
    ["MEDIUM", scan.mediumCount, rgb(0.85, 0.7, 0.2)],
    ["LOW", scan.lowCount, rgb(0.35, 0.55, 0.9)],
  ];
  const maxSev = Math.max(1, ...sevPairs.map(([, n]) => n));
  const barMax = CONTENT_W - 90;
  for (const [label, count, color] of sevPairs) {
    ensure(18);
    page.drawText(label, { x: MARGIN, y: y - 10, size: 9, font: regular, color: muted });
    const w = Math.max(count > 0 ? 4 : 0, (count / maxSev) * barMax);
    if (w > 0) {
      page.drawRectangle({ x: MARGIN + 70, y: y - 12, width: w, height: 10, color });
    }
    page.drawText(String(count), { x: MARGIN + 76 + w, y: y - 10, size: 9, font: bold, color: ink });
    y -= 16;
  }

  const modules = byModule(findings);
  y -= 6;
  write(bold, 11, "Диаграмма по модулям");
  const modPairs: Array<[string, number, RGB]> = [
    ["SCA", modules.SCA.length, rgb(0.4, 0.55, 0.85)],
    ["IaC", modules.IAC.length, rgb(0.3, 0.7, 0.55)],
    ["SAST", modules.SAST.length, rgb(0.7, 0.45, 0.75)],
  ];
  const maxMod = Math.max(1, ...modPairs.map(([, n]) => n));
  for (const [label, count, color] of modPairs) {
    ensure(18);
    page.drawText(label, { x: MARGIN, y: y - 10, size: 9, font: regular, color: muted });
    const w = Math.max(count > 0 ? 4 : 0, (count / maxMod) * barMax);
    if (w > 0) page.drawRectangle({ x: MARGIN + 70, y: y - 12, width: w, height: 10, color });
    page.drawText(String(count), { x: MARGIN + 76 + w, y: y - 10, size: 9, font: bold, color: ink });
    y -= 16;
  }

  const sections: Array<{ key: keyof typeof modules; title: string }> = [
    { key: "SCA", title: "1. SCA (зависимости)" },
    { key: "IAC", title: "2. IaC (инфраструктура)" },
    { key: "SAST", title: "3. SAST (исходный код)" },
  ];

  const showAll = scan.scannerType === "FULL" || scan.scannerType === "SCA" || scan.scannerType === "IAC" || scan.scannerType === "SAST";
  for (const section of sections) {
    if (scan.scannerType === "SCA" && section.key !== "SCA") continue;
    if (scan.scannerType === "IAC" && section.key !== "IAC") continue;
    if (scan.scannerType === "SAST" && section.key !== "SAST") continue;
    if (!showAll) continue;

    y -= 10;
    ensure(28);
    write(bold, 12, `${section.title} · ${modules[section.key].length}`);
    const items = modules[section.key];
    if (items.length === 0) {
      write(regular, 10, "Уязвимостей не обнаружено.");
      continue;
    }
    items.forEach((finding, index) => {
      y -= 4;
      ensure(36);
      const cvss = formatCvss(finding.cvssScore);
      write(bold, 10, `${index + 1}. ${finding.title}`);
      write(regular, 9, `${finding.severity}${cvss ? ` · CVSS ${cvss}` : ""} · ${finding.ruleId}`);
      write(regular, 9, `Категория: ${finding.category} · ${locationLabel(finding)}`);
      if (finding.description) write(regular, 8, finding.description.slice(0, 500));
      write(regular, 9, `Рекомендация: ${finding.remediationAdvice || remediationText(finding) || "—"}`);
    });
  }

  y -= 14;
  ensure(20);
  write(regular, 8, "Документ сформирован автоматически SECa.");

  const bytes = await pdf.save();
  const blob = new Blob([new Uint8Array(bytes)], { type: "application/pdf" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `secaudit-${scan.scannerType.toLowerCase()}-${scan.id}.pdf`;
  link.click();
  URL.revokeObjectURL(url);
}
