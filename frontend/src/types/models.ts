export type SharePermission = "view" | "download";

export interface DocumentItem {
  id: string;
  owner_id: string;
  title: string;
  original_filename: string;
  content_type: string;
  size_bytes: number;
  sha256_checksum: string;
  created_at: string;
  updated_at: string;
}

export interface OwnedDocumentItem extends DocumentItem {
  effective_permission: "owner";
  active_share_count: number;
  is_shared: boolean;
}

export interface SharedDocumentItem extends DocumentItem {
  permission: SharePermission;
  share_id: string;
  shared_at: string;
  expires_at: string | null;
  owner_email: string;
  owner_name: string;
}

export interface DocumentDetail extends DocumentItem {
  effective_permission: "owner" | "admin" | SharePermission;
  owner_email: string | null;
  owner_name: string | null;
}

export interface ShareDetail {
  id: string;
  document_id: string;
  recipient_id: string;
  granted_by_id: string;
  permission: SharePermission;
  revoked_at: string | null;
  expires_at: string | null;
  created_at: string;
  recipient_email: string;
  recipient_name: string;
}

export interface RecipientOption {
  id: string;
  email: string;
  full_name: string;
}

export interface AuditLogEntry {
  id: string;
  sequence_number: number;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  document_id: string | null;
  outcome: string;
  ip_address: string | null;
  metadata_json: Record<string, unknown>;
  previous_hash: string;
  current_hash: string;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditVerificationResponse {
  valid: boolean;
  checked_count: number;
  first_invalid_id: string | null;
  first_invalid_sequence: number | null;
  reason: string | null;
}
