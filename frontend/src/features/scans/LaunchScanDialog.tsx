import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { FileCode2, FileJson, X } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import { Field, TextArea, TextInput } from "../../components/ui/Field";
import { TabList, TabPanel, TabTrigger, TabsRoot } from "../../components/ui/Tabs";
import type { CodeFile, ScanLanguage, ScannerType, TargetSource } from "../../types/models";
import styles from "./Project.module.scss";

interface LaunchScanDialogProps {
  open: boolean;
  pending: boolean;
  error: string;
  initialMode?: ScannerType;
  lockMode?: boolean;
  onOpenChange: (open: boolean) => void;
  onStart: (input: {
    scannerType: ScannerType;
    targetSource: TargetSource;
    repoUrl?: string;
    language?: ScanLanguage;
    files?: CodeFile[];
  }) => void;
}

type Mode = "SCA" | "IAC" | "SAST" | "FULL";

const IAC_ACCEPT =
  ".yml,.yaml,.sh,.bash,.dockerfile,Dockerfile,text/yaml,text/x-shellscript,text/plain";
const SAST_ACCEPT = ".js,.jsx,.ts,.tsx,.go,.py,text/javascript,text/x-python,text/plain";

function isIaCFileName(name: string): boolean {
  const lower = name.toLowerCase().split(/[/\\]/).pop() ?? "";
  if (lower === "dockerfile" || lower.startsWith("dockerfile.") || lower.endsWith(".dockerfile")) return true;
  if (lower.endsWith(".sh") || lower.endsWith(".bash")) return true;
  if (["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].includes(lower)) return true;
  if (lower.startsWith("docker-compose.") && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) return true;
  if (lower.startsWith("compose.") && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) return true;
  return false;
}

function isLockFileName(name: string): boolean {
  const base = name.toLowerCase().split(/[/\\]/).pop() ?? "";
  return base === "package-lock.json" || base.endsWith("package-lock.json");
}

function isSastFileName(name: string): boolean {
  const lower = name.toLowerCase().split(/[/\\]/).pop() ?? "";
  return [".js", ".jsx", ".ts", ".tsx", ".go", ".py"].some((ext) => lower.endsWith(ext));
}

export function LaunchScanDialog({
  open,
  pending,
  error,
  initialMode = "SCA",
  lockMode = false,
  onOpenChange,
  onStart,
}: LaunchScanDialogProps) {
  const [mode, setMode] = useState<Mode>(initialMode === "SAST" || initialMode === "IAC" || initialMode === "FULL" ? initialMode : "SCA");
  const [language, setLanguage] = useState<ScanLanguage>("ALL");
  const [name, setName] = useState("package-lock.json");
  const [content, setContent] = useState("");
  const [files, setFiles] = useState<CodeFile[]>([]);
  const [repoUrl, setRepoUrl] = useState("");
  const [lockFileName, setLockFileName] = useState("");
  const [lockContent, setLockContent] = useState("");
  const [lockError, setLockError] = useState("");
  const [uploadHint, setUploadHint] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const multiInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    const next = initialMode === "SAST" || initialMode === "IAC" || initialMode === "FULL" || initialMode === "SCA" ? initialMode : "SCA";
    setMode(next);
    setLanguage("ALL");
    setFiles([]);
    setContent("");
    setUploadHint("");
    setName(next === "SAST" ? "app.ts" : next === "IAC" ? "Dockerfile" : "package-lock.json");
  }, [open, initialMode]);

  function addFile() {
    const trimmed = name.trim();
    if (!trimmed || !content.trim()) return;
    if (mode === "IAC" && !isIaCFileName(trimmed)) {
      setUploadHint("Нужен Dockerfile*, compose*.yml/.yaml или .sh/.bash");
      return;
    }
    if (mode === "SAST" && !isSastFileName(trimmed)) {
      setUploadHint("Нужен .js / .ts / .go / .py");
      return;
    }
    setUploadHint("");
    setFiles((current) => [...current.filter((file) => file.name !== trimmed), { name: trimmed, content }]);
    setContent("");
  }

  async function handleLockfileChange(event: ChangeEvent<HTMLInputElement>) {
    setLockError("");
    const selected = event.target.files?.[0];
    if (!selected) return;
    if (!isLockFileName(selected.name)) {
      setLockError("Нужен package-lock.json");
      return;
    }
    const text = await selected.text();
    if (!text.trim()) {
      setLockError("Файл пустой");
      return;
    }
    setLockFileName(selected.name);
    setLockContent(text);
  }

  async function handleMultiUpload(event: ChangeEvent<HTMLInputElement>) {
    setUploadHint("");
    const selected = Array.from(event.target.files ?? []);
    let accepted = 0;
    for (const file of selected) {
      const allow =
        (mode === "IAC" && isIaCFileName(file.name)) ||
        (mode === "SAST" && isSastFileName(file.name)) ||
        (mode === "FULL" && (isIaCFileName(file.name) || isLockFileName(file.name) || isSastFileName(file.name))) ||
        (mode === "SCA" && isLockFileName(file.name));
      if (!allow) continue;
      const text = await file.text();
      if (!text.trim()) continue;
      setFiles((current) => [...current.filter((item) => item.name !== file.name), { name: file.name, content: text }]);
      accepted += 1;
    }
    if (selected.length && !accepted) setUploadHint("Файлы не приняты для выбранного режима");
    if (multiInputRef.current) multiInputRef.current.value = "";
  }

  const showLock = mode === "SCA" || mode === "FULL";
  const defaultTab = mode === "SCA" || mode === "FULL" ? "lockfile" : mode === "IAC" || mode === "SAST" ? "files" : "git";
  const modes = (
    [
      ["SCA", "SCA"],
      ["IAC", "IaC"],
      ["SAST", "SAST"],
      ["FULL", "Полный аудит"],
    ] as const
  ).filter(([value]) => !lockMode || value === mode || mode === value);

  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Запуск проверки" compact>
      <div className={styles.stackCompact}>
        <div className={styles.modeRow} role="group" aria-label="Режим">
          {modes.map(([value, label]) => (
            <button
              key={value}
              type="button"
              className={mode === value ? styles.modeActive : styles.modeBtn}
              aria-pressed={mode === value}
              disabled={lockMode && value !== mode}
              onClick={() => {
                if (lockMode) return;
                setMode(value);
                setName(value === "SAST" ? "app.ts" : value === "IAC" ? "Dockerfile" : "package-lock.json");
              }}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "SAST" ? (
          <div className={styles.langRow} role="group" aria-label="Язык">
            {(
              [
                ["ALL", "Все"],
                ["JS", "JS/TS"],
                ["GO", "Go"],
                ["PYTHON", "Python"],
              ] as const
            ).map(([value, label]) => (
              <button
                key={value}
                type="button"
                className={language === value ? styles.modeActive : styles.modeBtn}
                aria-pressed={language === value}
                onClick={() => setLanguage(value)}
              >
                {label}
              </button>
            ))}
          </div>
        ) : null}

        <p className={styles.noteTight}>
          {mode === "SCA"
            ? "package-lock.json или GitHub."
            : mode === "IAC"
              ? "Dockerfile*, compose*.yml/.yaml, *.sh/*.bash."
              : mode === "SAST"
                ? "Исходники .js/.ts/.go/.py (язык выше)."
                : "SCA + IaC + SAST. Пустой модуль не роняет скан."}
        </p>

        <TabsRoot key={`${mode}-tabs`} defaultValue={defaultTab}>
          <TabList>
            {showLock ? <TabTrigger value="lockfile">Lock</TabTrigger> : null}
            <TabTrigger value="git">GitHub</TabTrigger>
            <TabTrigger value="files">Файлы</TabTrigger>
          </TabList>
          {showLock ? (
            <TabPanel value="lockfile">
              <div className={styles.stackCompact}>
                <input
                  ref={fileInputRef}
                  className={styles.fileInput}
                  type="file"
                  accept=".json,application/json"
                  onChange={(event) => void handleLockfileChange(event)}
                />
                <div className={styles.filePicker}>
                  <Button onClick={() => fileInputRef.current?.click()}>
                    <FileJson size={14} />
                    package-lock.json
                  </Button>
                  {lockFileName ? (
                    <div className={styles.fileChip}>
                      <span>{lockFileName}</span>
                      <button
                        type="button"
                        aria-label="Сбросить"
                        onClick={() => {
                          setLockFileName("");
                          setLockContent("");
                        }}
                      >
                        <X size={14} />
                      </button>
                    </div>
                  ) : (
                    <span className={styles.fileHint}>не выбран</span>
                  )}
                </div>
                {lockError ? <p className={styles.error}>{lockError}</p> : null}
                <Button
                  variant="primary"
                  disabled={pending || !lockContent}
                  onClick={() =>
                    onStart({
                      scannerType: mode,
                      targetSource: "LOCKFILE",
                      language: mode === "FULL" ? language : undefined,
                      files: [{ name: lockFileName || "package-lock.json", content: lockContent }],
                    })
                  }
                >
                  Запустить
                </Button>
              </div>
            </TabPanel>
          ) : null}
          <TabPanel value="git">
            <div className={styles.stackCompact}>
              <Field label="HTTPS URL">
                <TextInput
                  value={repoUrl}
                  onChange={(event) => setRepoUrl(event.target.value)}
                  placeholder="https://github.com/org/repo.git"
                />
              </Field>
              <Button
                variant="primary"
                disabled={pending || !repoUrl.trim()}
                onClick={() =>
                  onStart({
                    scannerType: mode,
                    targetSource: "GIT_REPO",
                    repoUrl,
                    language: mode === "SAST" || mode === "FULL" ? language : undefined,
                  })
                }
              >
                Клонировать и проверить
              </Button>
            </div>
          </TabPanel>
          <TabPanel value="files">
            <div className={styles.stackCompact}>
              <input
                ref={multiInputRef}
                className={styles.fileInput}
                type="file"
                multiple
                accept={mode === "SAST" ? SAST_ACCEPT : mode === "IAC" ? IAC_ACCEPT : `${IAC_ACCEPT},${SAST_ACCEPT},.json`}
                onChange={(event) => void handleMultiUpload(event)}
              />
              <div className={styles.filePicker}>
                <Button onClick={() => multiInputRef.current?.click()}>
                  <FileCode2 size={14} />
                  Выбрать файлы
                </Button>
                <span className={styles.fileHint}>несколько сразу</span>
              </div>
              <div className={styles.inlineFields}>
                <Field label="Имя">
                  <TextInput value={name} onChange={(event) => setName(event.target.value)} />
                </Field>
                <Button onClick={addFile}>Добавить</Button>
              </div>
              <Field label="Содержимое">
                <TextArea
                  className={styles.compactArea}
                  value={content}
                  onChange={(event) => setContent(event.target.value)}
                  spellCheck={false}
                  rows={4}
                />
              </Field>
              {uploadHint ? <p className={styles.error}>{uploadHint}</p> : null}
              {files.length > 0 ? (
                <div className={styles.fileList}>
                  {files.map((file) => (
                    <div key={file.name} className={styles.file}>
                      <span>{file.name}</span>
                      <button type="button" onClick={() => setFiles((c) => c.filter((item) => item.name !== file.name))}>
                        Убрать
                      </button>
                    </div>
                  ))}
                </div>
              ) : null}
              <Button
                variant="primary"
                disabled={pending || files.length === 0}
                onClick={() =>
                  onStart({
                    scannerType: mode,
                    targetSource: "CUSTOM_CODE",
                    language: mode === "SAST" || mode === "FULL" ? language : undefined,
                    files,
                  })
                }
              >
                Запустить
              </Button>
            </div>
          </TabPanel>
        </TabsRoot>
        {error ? <p className={styles.error}>{error}</p> : null}
      </div>
    </Modal>
  );
}
