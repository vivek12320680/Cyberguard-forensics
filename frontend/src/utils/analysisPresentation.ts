type MetadataForDisplay = {
  subject?: string;
  sender?: string;
  sender_name?: string;
  sender_email?: string;
  metadata_status?: Record<string, { status?: string }>;
  input_type?: string;
};

export const displaySubject = (metadata?: MetadataForDisplay): string => {
  const subject = metadata?.subject?.trim();
  return subject && !/^\(no subject\)$/i.test(subject) ? subject : 'Not provided';
};

export const displaySenderName = (metadata?: MetadataForDisplay): string => {
  if (metadata?.sender_name?.trim()) return metadata.sender_name;
  const legacySender = metadata?.sender || '';
  const match = legacySender.match(/^\s*(?:"([^"]+)"|'([^']+)'|([^<]+))\s*<[^>]+>\s*$/);
  return match ? (match[1] || match[2] || match[3] || '').trim() || 'Not provided' : 'Not provided';
};

export const displaySenderEmail = (metadata?: MetadataForDisplay): string => {
  if (metadata?.sender_email?.trim()) return metadata.sender_email;
  const legacySender = metadata?.sender || '';
  const bracketedAddress = legacySender.match(/<([^>]+)>/)?.[1];
  if (bracketedAddress) return bracketedAddress.trim();
  return /^[^<>\s]+@[^<>\s]+$/.test(legacySender.trim()) ? legacySender.trim() : 'Not provided';
};

export const displayMetadataValue = (
  metadata: MetadataForDisplay,
  field: string,
  value?: string
): string => {
  if (value?.trim()) return value;
  const status = metadata.metadata_status?.[field]?.status;
  if (status === 'missing' || status === 'not_provided') return 'Not provided';
  if (status === 'not_parsed') return 'Present in the message but not parsed';
  return 'Not recorded in this analysis';
};

export const displayInputType = (inputType?: string): string => {
  if (inputType === 'body_only') return 'Body-only input (no RFC 5322 headers)';
  if (inputType === 'gmail_dom_scan') return 'Gmail web page scan (visible headers & body; upload .eml for full transport headers)';
  if (inputType === 'legacy_unavailable') return 'Original input type unavailable for this legacy record';
  if (inputType === 'rfc5322_email') return 'RFC 5322 email headers parsed';
  return 'Input type not recorded in this analysis';
};
