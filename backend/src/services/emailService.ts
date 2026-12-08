import nodemailer from 'nodemailer';
import { config } from '../config';

export const isPasswordResetEmailConfigured = (): boolean =>
  config.SMTP_ENABLED &&
  Boolean(
    config.SMTP_HOST &&
    Number.isInteger(config.SMTP_PORT) &&
    config.SMTP_PORT > 0 &&
    config.SMTP_PORT <= 65535 &&
    config.SMTP_USER &&
    config.SMTP_PASS &&
    config.SMTP_FROM
  );

const createSmtpTransporter = () => {
  if (!isPasswordResetEmailConfigured()) {
    throw new Error('Password reset email delivery is not configured.');
  }

  return nodemailer.createTransport({
    host: config.SMTP_HOST,
    port: config.SMTP_PORT,
    secure: config.SMTP_SECURE,
    requireTLS: !config.SMTP_SECURE,
    auth: { user: config.SMTP_USER, pass: config.SMTP_PASS }
  });
};

export const sendPasswordResetEmail = async (email: string, resetUrl: string): Promise<void> => {
  const transporter = createSmtpTransporter();
  try {
    await transporter.sendMail({
      from: config.SMTP_FROM,
      to: email,
      subject: 'Reset your CyberGuard Forensics password',
      text: [
        'A password reset was requested for your CyberGuard Forensics account.',
        'Use this one-time link within 30 minutes to set a new password:',
        resetUrl,
        'If you did not request this, you can ignore this message.'
      ].join('\n\n')
    });
  } finally {
    transporter.close();
  }
};

export const verifyPasswordResetEmailConnection = async (): Promise<void> => {
  const transporter = createSmtpTransporter();
  try {
    await transporter.verify();
  } finally {
    transporter.close();
  }
};
