import crypto from 'crypto';

export const sha256OfStoredContent = (content: string | Buffer | undefined): string | null => {
  if (typeof content === 'string') {
    return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  }
  if (Buffer.isBuffer(content)) {
    return crypto.createHash('sha256').update(content).digest('hex');
  }
  return null;
};
