import { FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import { ConfirmModal } from "../components/ConfirmModal";
import type {
  DocumentDetail,
  RecipientOption,
  ShareDetail,
  SharePermission,
} from "../types/models";

interface SharingPageProps {
  documentId: string;
  onBack: () => void;
}

export function SharingPage({ documentId, onBack }: SharingPageProps) {
  const [doc, setDoc] = useState<DocumentDetail | null>(null);
  const [shares, setShares] = useState<ShareDetail[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [recipients, setRecipients] = useState<RecipientOption[]>([]);
  const [recipientsLoading, setRecipientsLoading] = useState(false);
  const [selectedEmail, setSelectedEmail] = useState("");
  const [permission, setPermission] = useState<SharePermission>("view");
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [updatingShareId, setUpdatingShareId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recipientError, setRecipientError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ShareDetail | null>(null);
  const [revoking, setRevoking] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [detail, shareList] = await Promise.all([
        api.getDocument(documentId),
        api.listShares(documentId),
      ]);
      setDoc(detail);
      setShares(shareList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sharing details");
    } finally {
      setLoading(false);
    }
  }, [documentId]);

  useEffect(() => {
    void loadAll();
  }, [documentId, loadAll]);

  useEffect(() => {
    let active = true;
    setRecipientsLoading(true);
    api
      .searchUsers(searchQuery)
      .then((list) => {
        if (active) {
          setRecipients(list);
          setRecipientError(null);
          setRecipientsLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setRecipients([]);
          setRecipientError(err instanceof Error ? err.message : "Unable to search users.");
          setRecipientsLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [searchQuery]);

  async function handleGrant(event: FormEvent) {
    event.preventDefault();
    if (!selectedEmail) {
      setError("Select a recipient first.");
      return;
    }
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      await api.createShare(documentId, selectedEmail, permission, null);
      setNotice(`Granted ${permission.toUpperCase()} access to ${selectedEmail}.`);
      setSelectedEmail("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to share document");
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePermissionToggle(share: ShareDetail, nextPerm: SharePermission) {
    setError(null);
    setNotice(null);
    setUpdatingShareId(share.id);
    try {
      await api.updateShare(documentId, share.id, nextPerm, share.expires_at);
      setNotice(`Updated ${share.recipient_email} to ${nextPerm.toUpperCase()}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update permission");
    } finally {
      setUpdatingShareId(null);
    }
  }

  async function confirmRevoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    setError(null);
    try {
      await api.revokeShare(documentId, revokeTarget.id);
      setNotice(`Immediately revoked access for ${revokeTarget.recipient_email}.`);
      setRevokeTarget(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Revocation failed");
    } finally {
      setRevoking(false);
    }
  }

  return (
    <section>
      <div className="between" style={{ marginBottom: "1rem" }}>
        <button type="button" className="btn" onClick={onBack}>
          &larr; Back to My Documents
        </button>
      </div>

      {notice && <div className="alert alert-success">{notice}</div>}
      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {loading ? (
        <div className="card">
          <p className="muted">Loading sharing settings...</p>
        </div>
      ) : (
        <>
          <div className="card">
            <div className="between page-heading">
              <div>
                <h2>Sharing Management</h2>
                {doc && <p className="muted">{doc.title}</p>}
              </div>
              <span className="count-pill">
                {shares.filter((share) => share.revoked_at === null).length} active
              </span>
            </div>
            <p className="muted">
              Only the document owner or authorized admin can grant, modify, or revoke shares.
            </p>
            <form onSubmit={handleGrant}>
              <div className="grid-cards">
                <div className="field">
                  <label htmlFor="recipient-search">Search Users</label>
                  <input
                    id="recipient-search"
                    type="text"
                    placeholder="Filter by name or email..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="recipient-select">Recipient</label>
                  <select
                    id="recipient-select"
                    required
                    value={selectedEmail}
                    onChange={(e) => setSelectedEmail(e.target.value)}
                  >
                    <option value="">-- Select recipient --</option>
                    {recipients.map((u) => (
                      <option key={u.id} value={u.email}>
                        {u.full_name} ({u.email})
                      </option>
                    ))}
                  </select>
                  {recipientsLoading ? (
                    <small className="field-note" role="status">Searching users...</small>
                  ) : recipientError ? (
                    <small className="field-note field-note-error" role="status">{recipientError}</small>
                  ) : searchQuery && recipients.length === 0 ? (
                    <small className="field-note" role="status">No matching users found.</small>
                  ) : null}
                </div>
                <div className="field">
                  <label htmlFor="share-perm">Permission</label>
                  <select
                    id="share-perm"
                    value={permission}
                    onChange={(e) => setPermission(e.target.value as SharePermission)}
                  >
                    <option value="view">VIEW (Inline view only)</option>
                    <option value="download">DOWNLOAD (View &amp; download)</option>
                  </select>
                </div>
              </div>
              <button type="submit" className="btn btn-primary" disabled={submitting || !!recipientError}>
                {submitting ? "Granting..." : "Grant Share"}
              </button>
            </form>
          </div>

          <div className="card">
            <h3>Share History &amp; Active Access</h3>
            {shares.length === 0 ? (
              <p className="muted">This document has not been shared yet.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipient</th>
                      <th>Permission</th>
                      <th>Status</th>
                      <th>Granted</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shares.map((s) => {
                      const isRevoked = s.revoked_at !== null;
                      return (
                        <tr key={s.id}>
                          <td>
                            <div>{s.recipient_name}</div>
                            <div className="muted">{s.recipient_email}</div>
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                s.permission === "download" ? "badge-download" : "badge-view"
                              }`}
                            >
                              {s.permission.toUpperCase()}
                            </span>
                          </td>
                          <td>
                            {isRevoked ? (
                              <span className="badge badge-denied">Revoked</span>
                            ) : (
                              <span className="badge badge-success">Active</span>
                            )}
                          </td>
                          <td>{new Date(s.created_at).toLocaleString()}</td>
                          <td>
                            {!isRevoked ? (
                              <div className="row">
                                <button
                                  type="button"
                                  className="btn"
                                  disabled={updatingShareId !== null}
                                  onClick={() =>
                                    handlePermissionToggle(
                                      s,
                                      s.permission === "view" ? "download" : "view",
                                    )
                                  }
                                >
                                  {updatingShareId === s.id
                                    ? "Updating..."
                                    : `Switch to ${s.permission === "view" ? "DOWNLOAD" : "VIEW"}`}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-danger"
                                  disabled={updatingShareId !== null}
                                  onClick={() => setRevokeTarget(s)}
                                >
                                  Revoke
                                </button>
                              </div>
                            ) : (
                              <span className="muted">
                                Revoked {new Date(s.revoked_at!).toLocaleString()}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {revokeTarget && (
        <ConfirmModal
          title="Revoke Share Immediately"
          message={`Revoke ${revokeTarget.recipient_email}'s access? Subsequent view and download requests will be denied immediately.`}
          confirmLabel="Revoke Access"
          busy={revoking}
          onConfirm={confirmRevoke}
          onCancel={() => setRevokeTarget(null)}
        />
      )}
    </section>
  );
}
