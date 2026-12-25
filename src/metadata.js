/**
 * Metadata extraction helpers for waiver/suppression comments.
 * All regular expressions are linear-time (no nested quantifiers).
 */

import { parseIsoDate } from "./dates.js";

const EXPIRY_PATTERN =
  /\b(?:exp|expires|expiry|expiration|until|effectiveuntil|ignoreuntil)\s*[:=]\s*(\d{4}-\d{2}-\d{2})/i;

const LOOSE_EXPIRY_PATTERN =
  /\b(?:exp|expires|expiry|expiration|until|effectiveuntil|ignoreuntil)\s*[:=]\s*([^\s),;\]"']+)/i;

const TICKET_PATTERNS = [
  /https?:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:issues|pull)\/\d+/i,
  /\b[A-Z][A-Z0-9]{1,10}-\d+\b/,
  /\bGH-\d+\b/i,
  /(?:^|[\s(])#(\d{1,7})\b/,
];

const OWNER_KEYED_PATTERN = /\bowner\s*[:=]\s*(@?[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)/i;
const OWNER_HANDLE_PATTERN = /(?:^|[\s(,;])(@[A-Za-z][A-Za-z0-9_-]{0,38}(?:\/[A-Za-z0-9_.-]+)?)/;

const REASON_KEYED_PATTERN = /\breason\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^;,)\]]+))/i;
const DOUBLE_DASH_REASON_PATTERN = /\s--\s+(.+)$/;

/**
 * Clean trailing comment delimiters and whitespace from metadata text.
 *
 * @param {string} raw
 * @returns {string}
 */
export function stripTrailingCommentChars(raw) {
  return raw.replace(/\s*\*\/\s*$/, "").replace(/\s*-->\s*$/, "").trim();
}

/**
 * Extract structured governance metadata from trailing comment text.
 *
 * @param {string} rawText
 * @returns {{
 *   expires: string | null,
 *   rawExpiry: string | null,
 *   expiryValid: boolean,
 *   ticket: string | null,
 *   owner: string | null,
 *   reason: string | null
 * }}
 */
export function extractMetadata(rawText) {
  const text = stripTrailingCommentChars(rawText || "");

  let expires = null;
  let rawExpiry = null;
  let expiryValid = true;

  const expiryMatch = EXPIRY_PATTERN.exec(text);
  if (expiryMatch) {
    rawExpiry = expiryMatch[1];
    if (parseIsoDate(rawExpiry) !== null) {
      expires = rawExpiry;
      expiryValid = true;
    } else {
      expiryValid = false;
    }
  } else {
    const looseMatch = LOOSE_EXPIRY_PATTERN.exec(text);
    if (looseMatch) {
      rawExpiry = looseMatch[1];
      expiryValid = false;
    }
  }

  let ticket = null;
  for (const pattern of TICKET_PATTERNS) {
    const match = pattern.exec(text);
    if (match) {
      ticket = match[1] ? `#${match[1]}` : match[0].trim();
      break;
    }
  }

  let owner = null;
  const ownerKeyed = OWNER_KEYED_PATTERN.exec(text);
  if (ownerKeyed) {
    owner = ownerKeyed[1];
  } else {
    const handleMatch = OWNER_HANDLE_PATTERN.exec(text);
    if (handleMatch && !handleMatch[1].startsWith("@ts-")) {
      owner = handleMatch[1];
    }
  }

  let reason = null;
  const reasonKeyed = REASON_KEYED_PATTERN.exec(text);
  if (reasonKeyed) {
    const value = (reasonKeyed[1] ?? reasonKeyed[2] ?? reasonKeyed[3] ?? "").trim();
    if (hasMeaningfulReason(value)) reason = value;
  } else {
    const dashMatch = DOUBLE_DASH_REASON_PATTERN.exec(text);
    if (dashMatch) {
      const cleaned = removeStructuredTokens(dashMatch[1]);
      if (hasMeaningfulReason(cleaned)) reason = cleaned;
    } else {
      const fallback = removeStructuredTokens(
        text.replace(/^[:\-–—,;.\s]+/, "").trim()
      );
      if (hasMeaningfulReason(fallback)) reason = fallback;
    }
  }

  return {
    expires,
    rawExpiry,
    expiryValid,
    ticket,
    owner,
    reason,
  };
}

/**
 * Strip structured metadata fields (exp, ticket, owner) so we can verify
 * whether actual prose justification remains.
 *
 * @param {string} text
 * @returns {string}
 */
function removeStructuredTokens(text) {
  return text
    .replace(/\b(?:exp|expires|expiry|expiration|until|effectiveuntil|ignoreuntil)\s*[:=]\s*[^\s),;\]]+/gi, "")
    .replace(/\bowner\s*[:=]\s*@?[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?/gi, "")
    .replace(/\bticket\s*[:=]\s*[^\s),;\]]+/gi, "")
    .replace(/https?:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:issues|pull)\/\d+/gi, "")
    .replace(/\b[A-Z][A-Z0-9]{1,10}-\d+\b/g, "")
    .replace(/\bGH-\d+\b/gi, "")
    .replace(/(?:^|[\s(])#\d{1,7}\b/g, "")
    .replace(/(?:^|[\s(,;])@[A-Za-z][A-Za-z0-9_-]{0,38}(?:\/[A-Za-z0-9_.-]+)?/g, "")
    .replace(/[()[\],;:]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Return true if the remaining text contains a real justification (at least 3 letters).
 *
 * @param {string} value
 * @returns {boolean}
 */
function hasMeaningfulReason(value) {
  if (!value) return false;
  const letters = value.match(/[A-Za-z]/g);
  return Boolean(letters && letters.length >= 3);
}
