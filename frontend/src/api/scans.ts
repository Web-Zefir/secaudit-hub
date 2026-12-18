import type {
  CodeFile,
  Finding,
  FindingStatus,
  ScannerType,
  ScanJob,
  ScanLanguage,
  ScanResponse,
  TargetSource,
} from "../types/models";
import { http } from "./client";

export interface StartScanInput {
  scannerType: ScannerType;
  targetSource: TargetSource;
  repoUrl?: string;
  language?: ScanLanguage;
  files?: CodeFile[];
}

export class ScansApi {
  async list(projectId: string): Promise<ScanJob[]> {
    const response = await http.get<ScanJob[]>(`/projects/${projectId}/scans`);
    return response.data;
  }

  async get(scanId: string): Promise<ScanResponse> {
    const response = await http.get<ScanResponse>(`/scans/${scanId}`);
    return response.data;
  }

  async create(projectId: string, input: StartScanInput): Promise<ScanJob> {
    const response = await http.post<ScanJob>(`/projects/${projectId}/scans`, input);
    return response.data;
  }

  async updateFinding(id: string, status: FindingStatus): Promise<Finding> {
    const response = await http.patch<Finding>(`/findings/${id}/status`, { status });
    return response.data;
  }
}

export const scansApi = new ScansApi();
