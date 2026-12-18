import type { Dashboard, Project } from "../types/models";
import { http } from "./client";

export interface CreateProjectInput {
  name: string;
  description: string;
  repoUrl: string;
  language: string;
}

export class ProjectsApi {
  async dashboard(): Promise<Dashboard> {
    const response = await http.get<Dashboard>("/dashboard");
    return response.data;
  }

  async list(): Promise<Project[]> {
    const response = await http.get<Project[]>("/projects");
    return response.data;
  }

  async get(projectId: string): Promise<Project> {
    const response = await http.get<Project>(`/projects/${projectId}`);
    return response.data;
  }

  async create(input: CreateProjectInput): Promise<Project> {
    const response = await http.post<Project>("/projects", input);
    return response.data;
  }

  async rename(projectId: string, name: string): Promise<Project> {
    const response = await http.patch<Project>(`/projects/${projectId}`, { name });
    return response.data;
  }

  async remove(projectId: string): Promise<void> {
    await http.delete(`/projects/${projectId}`);
  }
}

export const projectsApi = new ProjectsApi();
