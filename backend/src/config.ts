import dotenv from 'dotenv';
dotenv.config();

const jwtSecret = process.env.JWT_SECRET?.trim();
const insecureSecretPattern = /(?:change.?me|your[-_ ]|replace[-_ ]|example|placeholder|super[-_ ]?secret|password)/i;

if (
  !jwtSecret ||
  jwtSecret.length < 32 ||
  new Set(jwtSecret).size < 16 ||
  insecureSecretPattern.test(jwtSecret) ||
  /^([a-z0-9])\1+$/i.test(jwtSecret)
) {
  throw new Error('JWT_SECRET must be set to a unique, high-entropy value of at least 32 characters.');
}

const nodeEnv = process.env.NODE_ENV || 'development';
const demoSeedingEnabled = process.env.ENABLE_DEMO_SEEDING === 'true';
if (demoSeedingEnabled && !['development', 'demo'].includes(nodeEnv)) {
  throw new Error('Demo seeding is permitted only in development or demo mode.');
}

const frontendUrl = process.env.FRONTEND_URL || 'http://localhost:3000';
const parsedFrontendUrl = new URL(frontendUrl);
if (!['http:', 'https:'].includes(parsedFrontendUrl.protocol) || parsedFrontendUrl.username || parsedFrontendUrl.password) {
  throw new Error('FRONTEND_URL must be an HTTP(S) URL without embedded credentials.');
}

export const config = {
  PORT: process.env.PORT ? parseInt(process.env.PORT) : 5000,
  MONGO_URI: process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/email_forensics_db',
  JWT_SECRET: jwtSecret,
  PYTHON_SERVICE_URL: process.env.PYTHON_SERVICE_URL || 'http://127.0.0.1:8000',
  NODE_ENV: nodeEnv,
  DEMO_MODE: demoSeedingEnabled,
  DEMO_ADMIN_EMAIL: process.env.DEMO_ADMIN_EMAIL?.trim().toLowerCase() || '',
  DEMO_ADMIN_PASSWORD: process.env.DEMO_ADMIN_PASSWORD || '',
  DEMO_USER_EMAIL: process.env.DEMO_USER_EMAIL?.trim().toLowerCase() || '',
  DEMO_USER_PASSWORD: process.env.DEMO_USER_PASSWORD || '',
  FRONTEND_URL: parsedFrontendUrl.origin,
  SMTP_ENABLED: process.env.SMTP_ENABLED === 'true',
  SMTP_HOST: process.env.SMTP_HOST?.trim() || '',
  SMTP_PORT: process.env.SMTP_PORT ? Number(process.env.SMTP_PORT) : 587,
  SMTP_SECURE: process.env.SMTP_SECURE === 'true',
  SMTP_USER: process.env.SMTP_USER || '',
  SMTP_PASS: process.env.SMTP_PASS || '',
  SMTP_FROM: process.env.SMTP_FROM?.trim() || '',
  BREVO_API_KEY: process.env.BREVO_API_KEY?.trim() || '',
  GEMINI_API_KEY: process.env.GEMINI_API_KEY?.trim() || '',
  GEMINI_MODEL: process.env.GEMINI_MODEL?.trim() || 'gemini-3.5-flash-lite'
};
