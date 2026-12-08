import { createHash, randomBytes } from 'crypto';
import { Types } from 'mongoose';
import { PasswordResetToken } from '../models/PasswordResetToken';

export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

export const hashResetToken = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

export const issuePasswordResetToken = async (
  userId: Types.ObjectId,
  authVersion: number
): Promise<{ token: string; expiresAt: Date }> => {
  const token = randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + PASSWORD_RESET_TTL_MS);
  await PasswordResetToken.findOneAndUpdate(
    { userId },
    { userId, tokenHash: hashResetToken(token), authVersion, expiresAt },
    { upsert: true, new: true, setDefaultsOnInsert: true }
  );
  return { token, expiresAt };
};
