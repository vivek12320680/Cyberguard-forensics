import axios from 'axios';
import nodemailer from 'nodemailer';
import { config } from '../config';

const parseSenderAddress = (rawFrom: string): { name?: string; email: string } => {
  const match = rawFrom.match(/^\s*(?:"?([^"<]+?)"?\s*)?<([^>\s]+@[^>\s]+)>\s*$/);
  if (match) {
    return {
      ...(match[1]?.trim() ? { name: match[1].trim() } : {}),
      email: match[2].trim()
    };
  }
  return { email: rawFrom.trim() };
};

const isBrevoEmailConfigured = (): boolean =>
  Boolean(config.BREVO_API_KEY && (config.SMTP_FROM || config.SMTP_USER));

const isSmtpTransportConfigured = (): boolean =>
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

export const isPasswordResetEmailConfigured = (): boolean =>
  isBrevoEmailConfigured() || isSmtpTransportConfigured();

const createSmtpTransporter = () => {
  if (!isSmtpTransportConfigured()) {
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
  const subject = 'Reset your CyberGuard Forensics password';
  const textContent = [
    'A password reset was requested for your CyberGuard Forensics account.',
    'Use this one-time link within 30 minutes to set a new password:',
    resetUrl,
    'If you did not request this, you can ignore this message.'
  ].join('\n\n');

  if (isBrevoEmailConfigured()) {
    const sender = parseSenderAddress(config.SMTP_FROM || config.SMTP_USER);
    await axios.post(
      'https://api.brevo.com/v3/smtp/email',
      {
        sender,
        to: [{ email }],
        subject,
        textContent
      },
      {
        headers: {
          'api-key': config.BREVO_API_KEY,
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        timeout: 10000
      }
    );
    return;
  }

  const transporter = createSmtpTransporter();
  try {
    await transporter.sendMail({
      from: config.SMTP_FROM,
      to: email,
      subject,
      text: textContent
    });
  } finally {
    transporter.close();
  }
};

export const verifyPasswordResetEmailConnection = async (): Promise<void> => {
  if (isBrevoEmailConfigured()) {
    await axios.get('https://api.brevo.com/v3/account', {
      headers: {
        'api-key': config.BREVO_API_KEY,
        Accept: 'application/json'
      },
      timeout: 10000
    });
    return;
  }

  const transporter = createSmtpTransporter();
  try {
    await transporter.verify();
  } finally {
    transporter.close();
  }
};
