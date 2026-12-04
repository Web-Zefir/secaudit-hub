import { useState, type ChangeEvent } from "react";
import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import { Field, TextArea, TextInput } from "../../components/ui/Field";
import { TabList, TabPanel, TabTrigger, TabsRoot } from "../../components/ui/Tabs";
import type { CodeFile, TargetSource } from "../../types/models";
import styles from "./Project.module.scss";

interface LaunchScanDialogProps {
  open: boolean;
  pending: boolean;
  error: string;
  onOpenChange: (open: boolean) => void;
  onStart: (input: { targetSource: TargetSource; repoUrl?: string; files?: CodeFile[] }) => void;
}

export function LaunchScanDialog({ open, pending, error, onOpenChange, onStart }: LaunchScanDialogProps) {
  const [name, setName] = useState("snippet.go");
  const [content, setContent] = useState("");
  const [files, setFiles] = useState<CodeFile[]>([]);
  const [repoUrl, setRepoUrl] = useState("");
  const [lockFileName, setLockFileName] = useState("");
  const [lockContent, setLockContent] = useState("");
  const [lockError, setLockError] = useState("");

  function addFile() {
    const trimmed = name.trim();
    if (!trimmed || !content.trim()) return;
    setFiles((current) => [...current.filter((file) => file.name !== trimmed), { name: trimmed, content }]);
    setContent("");
  }

  async function handleLockfileChange(event: ChangeEvent<HTMLInputElement>) {
    setLockError("");
    const selected = event.target.files?.[0];
    if (!selected) return;
    if (!selected.name.endsWith(".json")) {
      setLockError("Выберите файл package-lock.json в формате .json");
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

  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Запустить проверку">
      <TabsRoot defaultValue="code">
        <TabList>
          <TabTrigger value="code">Вставить свой код / файлы</TabTrigger>
          <TabTrigger value="lockfile">package-lock.json (SCA)</TabTrigger>
          <TabTrigger value="git">Git-репозиторий по URL</TabTrigger>
        </TabList>
        <TabPanel value="code">
          <div className={styles.stack}>
            <Field label="Имя файла">
              <TextInput value={name} onChange={(event) => setName(event.target.value)} />
            </Field>
            <Field label="Содержимое">
              <TextArea value={content} onChange={(event) => setContent(event.target.value)} spellCheck={false} />
            </Field>
            <Button onClick={addFile}>Добавить файл</Button>
            <div className={styles.fileList}>
              {files.map((file) => (
                <div key={file.name} className={styles.file}>
                  <span>{file.name}</span>
                  <button
                    type="button"
                    onClick={() => setFiles((current) => current.filter((item) => item.name !== file.name))}
                  >
                    Убрать
                  </button>
                </div>
              ))}
            </div>
            <Button
              variant="primary"
              disabled={pending || files.length === 0}
              onClick={() => onStart({ targetSource: "CUSTOM_CODE", files })}
            >
              Сканировать файлы
            </Button>
          </div>
        </TabPanel>
        <TabPanel value="lockfile">
          <div className={styles.stack}>
            <Field label="Файл package-lock.json">
              <input type="file" accept=".json,application/json" onChange={handleLockfileChange} />
            </Field>
            {lockFileName ? <p className={styles.note}>Выбран файл: {lockFileName}</p> : null}
            {lockError ? <p className={styles.error}>{lockError}</p> : null}
            <Button
              variant="primary"
              disabled={pending || !lockContent}
              onClick={() =>
                onStart({
                  targetSource: "LOCKFILE",
                  files: [{ name: lockFileName || "package-lock.json", content: lockContent }],
                })
              }
            >
              Проверить зависимости (OSV)
            </Button>
          </div>
        </TabPanel>
        <TabPanel value="git">
          <div className={styles.stack}>
            <Field label="Публичный HTTPS URL">
              <TextInput
                value={repoUrl}
                onChange={(event) => setRepoUrl(event.target.value)}
                placeholder="https://github.com/org/repo.git"
              />
            </Field>
            <p className={styles.note}>
              Клонирование shallow (`git clone --depth 1`) во временную директорию. Локальные и приватные адреса
              отклоняются.
            </p>
            <Button
              variant="primary"
              disabled={pending || repoUrl.trim() === ""}
              onClick={() => onStart({ targetSource: "GIT_REPO", repoUrl })}
            >
              Клонировать и проверить
            </Button>
          </div>
        </TabPanel>
      </TabsRoot>
      {error ? <p className={styles.error}>{error}</p> : null}
    </Modal>
  );
}
