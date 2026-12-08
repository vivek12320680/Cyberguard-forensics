import { isPasswordResetEmailConfigured, verifyPasswordResetEmailConnection } from '../services/emailService';

async function verifySmtp(): Promise<void> {
  if (!isPasswordResetEmailConfigured()) {
    console.error('SMTP is not fully configured. Set SMTP_ENABLED=true and complete the SMTP variables in backend/.env.');
    process.exitCode = 1;
    return;
  }

  try {
    await verifyPasswordResetEmailConnection();
    console.log('SMTP connection and authentication verified. No email was sent; credentials were not displayed.');
  } catch (error) {
    const rawCode = typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code: unknown }).code)
      : '';
    const safeCode = /^[A-Z0-9_]+$/i.test(rawCode) ? rawCode : 'UNKNOWN';
    console.error(`SMTP verification failed (code: ${safeCode}). Credentials were not displayed.`);
    process.exitCode = 1;
  }
}

void verifySmtp();
