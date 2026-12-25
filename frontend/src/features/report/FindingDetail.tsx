import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { NeutralBadge, SeverityBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { locationLabel, remediationText, statusLabel, formatCvss } from "../../lib/format";
import type { Finding, FindingStatus } from "../../types/models";
import styles from "./Report.module.scss";

interface FindingDetailProps {
  finding: Finding;
  pending: boolean;
  onStatus: (status: FindingStatus) => void;
}

export function FindingDetail({ finding, pending, onStatus }: FindingDetailProps) {
  const [copied, setCopied] = useState(false);
  const cvss = formatCvss(finding.cvssScore);
  const advisory = finding.advisoryId || finding.ruleId;
  const cve = finding.ruleId.startsWith("CVE-") ? finding.ruleId : "";
  const pkg =
    finding.packageName && finding.packageVersion
      ? `${finding.packageName}@${finding.packageVersion}`
      : finding.vulnerableLine;
  const fix = remediationText(finding);
  const isSca = Boolean(finding.packageName) || finding.category === "Зависимости";

  async function copyFix() {
    if (!fix) return;
    try {
      await navigator.clipboard.writeText(fix);
    } catch {
      const area = document.createElement("textarea");
      area.value = fix;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      document.body.removeChild(area);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  return (
    <article className={styles.detail}>
      <h2 className={styles.title}>{finding.title}</h2>
      <div className={styles.tags}>
        <SeverityBadge severity={finding.severity} />
        {cvss ? <NeutralBadge>{cvss}</NeutralBadge> : null}
        {cve ? <NeutralBadge>{cve}</NeutralBadge> : <NeutralBadge>{advisory}</NeutralBadge>}
        {cve && advisory && advisory !== cve ? <NeutralBadge>{advisory}</NeutralBadge> : null}
        <NeutralBadge>{finding.category}</NeutralBadge>
        <NeutralBadge>{statusLabel(finding.status)}</NeutralBadge>
      </div>
      <div className={styles.metaGrid}>
        {pkg ? (
          <div>
            <div className={styles.kicker}>Пакет</div>
            <div className={styles.mono}>{pkg}</div>
          </div>
        ) : null}
        <div>
          <div className={styles.kicker}>Источник</div>
          <div className={styles.mono}>{locationLabel(finding)}</div>
        </div>
      </div>
      <p className={styles.description}>{finding.description}</p>
      {isSca ? null : (
        <pre className={styles.code}>
          <code>{finding.codeSnippet}</code>
        </pre>
      )}
      <div className={styles.diff}>
        <div>
          <h3>{isSca ? "Уязвимая версия" : "Уязвимый код"}</h3>
          <pre>
            <code>{finding.vulnerableLine || pkg}</code>
          </pre>
        </div>
        <div>
          <h3>{isSca ? "Исправление" : "Исправленный код"}</h3>
          <pre className={styles.fix}>
            <code>{fix || "Безопасная версия не указана в advisory."}</code>
          </pre>
        </div>
      </div>
      <p className={styles.advice}>{finding.remediationAdvice}</p>
      <div className={styles.row}>
        <Button className={copied ? styles.copied : undefined} disabled={!fix} onClick={() => void copyFix()}>
          {copied ? <Check size={16} /> : <Copy size={16} />}
          {copied ? "Скопировано" : "Скопировать исправление"}
        </Button>
        <Button variant="primary" disabled={pending} onClick={() => onStatus("RESOLVED")}>
          Отметить как исправленную
        </Button>
        <Button disabled={pending} onClick={() => onStatus("FALSE_POSITIVE")}>
          Ложное срабатывание
        </Button>
        {finding.status !== "OPEN" ? (
          <Button disabled={pending} onClick={() => onStatus("OPEN")}>
            Вернуть в открытые
          </Button>
        ) : null}
      </div>
    </article>
  );
}
