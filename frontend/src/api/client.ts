import type { AuthSessionResponse, User } from "../types/auth";
import type {
  AuditLogListResponse,
  AuditVerificationResponse,
  DocumentDetail,
  DocumentItem,
  OwnedDocumentItem,
  RecipientOption,
  ShareDetail,
  SharedDocumentItem,
  SharePermission,
} from "../types/models";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api/v1";
const CSRF_TOKEN_STORAGE_KEY = "trustvault_csrf_token";

let onUnauthorized: (() => void) | null = null;
let memoryCsrfToken: string | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

function getCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(^| )${name}=([^;]+)`));
  return match ? decodeURIComponent(match[2]) : null;
}

function setCsrfToken(token: string | null): void {
  memoryCsrfToken = token;
  if (token) {
    window.localStorage.setItem(CSRF_TOKEN_STORAGE_KEY, token);
  } else {
    window.localStorage.removeItem(CSRF_TOKEN_STORAGE_KEY);
  }
}

async function rawFetch(path: string, options: RequestInit = {}): Promise<Response> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  const isFormData = typeof FormData !== "undefined" && options.body instanceof FormData;

  if (!isFormData && !headers.has("Content-Type") && options.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }

  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrfToken =
      getCookie("trustvault_csrf") ??
      memoryCsrfToken ??
      window.localStorage.getItem(CSRF_TOKEN_STORAGE_KEY);
    if (csrfToken) {
      headers.set("X-CSRF-Token", csrfToken);
    }
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (response.status === 401) {
    setCsrfToken(null);
    if (
      path !== "/auth/login" &&
      path !== "/auth/register" &&
      path !== "/auth/verify-email" &&
      path !== "/auth/resend-verification" &&
      path !== "/auth/me"
    ) {
      onUnauthorized?.();
    }
  }

  if (!response.ok) {
    const body = await response.json().catch(() => ({ detail: `Request failed (${response.status})` }));
    throw new Error(typeof body.detail === "string" ? body.detail : `HTTP ${response.status}`);
  }

  return response;
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await rawFetch(path, options);
  if (response.status === 204) {
    return undefined as T;
  }
  return response.json() as Promise<T>;
}

export const api = {
  // Auth
  register: (email: string, fullName: string, password: string) =>
    request<User>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name: fullName, password }),
    }),

  verifyEmail: (token: string) =>
    request<{ message: string }>("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  resendVerification: (email: string) =>
    request<{ message: string }>("/auth/resend-verification", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  login: async (email: string, password: string) => {
    const session = await request<AuthSessionResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setCsrfToken(session.csrf_token);
    return session;
  },

  logout: async () => {
    const res = await request<{ message: string }>("/auth/logout", {
      method: "POST",
    });
    setCsrfToken(null);
    return res;
  },

  me: () => request<User>("/auth/me"),

  // Users
  updateProfile: (fullName: string) =>
    request<User>("/users/me", {
      method: "PATCH",
      body: JSON.stringify({ full_name: fullName }),
    }),

  searchUsers: (query: string) =>
    request<RecipientOption[]>(`/users/search?q=${encodeURIComponent(query)}`),

  // Documents
  uploadDocument: (title: string, file: File) => {
    const formData = new FormData();
    formData.append("title", title);
    formData.append("file", file);
    return request<DocumentItem>("/documents", {
      method: "POST",
      body: formData,
    });
  },

  listOwnedDocuments: () => request<OwnedDocumentItem[]>("/documents/owned"),

  listSharedWithMe: () => request<SharedDocumentItem[]>("/documents/shared-with-me"),

  getDocument: (documentId: string) => request<DocumentDetail>(`/documents/${documentId}`),

  updateDocumentTitle: (documentId: string, title: string) =>
    request<DocumentItem>(`/documents/${documentId}`, {
      method: "PATCH",
      body: JSON.stringify({ title }),
    }),

  deleteDocument: (documentId: string) =>
    request<void>(`/documents/${documentId}`, {
      method: "DELETE",
    }),

  fetchViewBlob: async (documentId: string): Promise<Blob> => {
    const response = await rawFetch(`/documents/${documentId}/view`);
    return response.blob();
  },

  downloadDocument: async (documentId: string, fallbackFilename: string): Promise<void> => {
    const response = await rawFetch(`/documents/${documentId}/download`);
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    try {
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = fallbackFilename;
      document.body.appendChild(link);
      link.click();
      link.remove();
    } finally {
      URL.revokeObjectURL(objectUrl);
    }
  },

  // Sharing
  listShares: (documentId: string) => request<ShareDetail[]>(`/documents/${documentId}/shares`),

  createShare: (
    documentId: string,
    recipientEmail: string,
    permission: SharePermission,
    expiresAt: string | null = null,
  ) =>
    request<ShareDetail>(`/documents/${documentId}/shares`, {
      method: "POST",
      body: JSON.stringify({
        recipient_email: recipientEmail,
        permission,
        expires_at: expiresAt,
      }),
    }),

  updateShare: (
    documentId: string,
    shareId: string,
    permission: SharePermission,
    expiresAt: string | null = null,
  ) =>
    request<ShareDetail>(`/documents/${documentId}/shares/${shareId}`, {
      method: "PATCH",
      body: JSON.stringify({ permission, expires_at: expiresAt }),
    }),

  revokeShare: (documentId: string, shareId: string) =>
    request<void>(`/documents/${documentId}/shares/${shareId}`, {
      method: "DELETE",
    }),

  // Audit logs
  listAuditLogs: (params: {
    action?: string;
    document_id?: string;
    outcome?: string;
    start_date?: string;
    end_date?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.action) qs.set("action", params.action);
    if (params.document_id) qs.set("document_id", params.document_id);
    if (params.outcome) qs.set("outcome", params.outcome);
    if (params.start_date) qs.set("start_date", params.start_date);
    if (params.end_date) qs.set("end_date", params.end_date);
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    return request<AuditLogListResponse>(`/audit-logs?${qs.toString()}`);
  },

  verifyAuditChain: () => request<AuditVerificationResponse>("/audit-logs/verify"),
};
