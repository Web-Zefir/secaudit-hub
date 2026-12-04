import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { createContext, useContext, useEffect, useMemo, type ReactNode } from "react";
import { authApi } from "../api/auth";
import { setUnauthorizedHandler } from "../api/client";
import type { User } from "../types/models";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const meKey = ["auth", "me"] as const;

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const me = useQuery({
    queryKey: meKey,
    queryFn: () => authApi.me(),
    retry: false,
  });
  const loginMutation = useMutation({
    mutationFn: (input: { email: string; password: string }) => authApi.login(input.email, input.password),
    onSuccess: (user) => {
      queryClient.setQueryData(meKey, user);
    },
  });
  const registerMutation = useMutation({
    mutationFn: (input: { name: string; email: string; password: string }) =>
      authApi.register(input.name, input.email, input.password),
    onSuccess: (user) => {
      queryClient.setQueryData(meKey, user);
    },
  });
  const logoutMutation = useMutation({
    mutationFn: () => authApi.logout(),
    onSuccess: () => {
      queryClient.setQueryData(meKey, null);
      void navigate({ to: "/login" });
    },
  });

  useEffect(() => {
    setUnauthorizedHandler(() => {
      queryClient.setQueryData(meKey, null);
      void navigate({ to: "/login" });
    });
  }, [navigate, queryClient]);

  const value = useMemo<AuthContextValue>(
    () => ({
      user: me.data ?? null,
      loading: me.isPending,
      login: (email, password) => loginMutation.mutateAsync({ email, password }).then(() => undefined),
      register: (name, email, password) => registerMutation.mutateAsync({ name, email, password }).then(() => undefined),
      logout: () => logoutMutation.mutateAsync().then(() => undefined),
    }),
    [me.data, me.isPending, loginMutation, registerMutation, logoutMutation],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return value;
}
