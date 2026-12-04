import axios from "axios";
import type { User } from "../types/models";
import { http } from "./client";

export class AuthApi {
  async me(): Promise<User | null> {
    try {
      const response = await http.get<User>("/auth/me");
      return response.data;
    } catch (error) {
      if (axios.isAxiosError(error) && error.response?.status === 401) {
        return null;
      }
      throw error;
    }
  }

  async login(email: string, password: string): Promise<User> {
    const response = await http.post<User>("/auth/login", { email, password });
    return response.data;
  }

  async register(name: string, email: string, password: string): Promise<User> {
    const response = await http.post<User>("/auth/register", { name, email, password });
    return response.data;
  }

  async logout(): Promise<void> {
    await http.post("/auth/logout");
  }
}

export const authApi = new AuthApi();
