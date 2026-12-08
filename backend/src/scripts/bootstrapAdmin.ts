import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import { config } from '../config';
import { User } from '../models/User';

async function bootstrapAdmin(): Promise<void> {
  const email = process.env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  if (!email || !password) {
    throw new Error('Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD for this one-time command.');
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('BOOTSTRAP_ADMIN_EMAIL must be a valid email address.');
  }
  if (password.length < 16 || /(?:change.?me|your[-_ ]|replace[-_ ]|example|placeholder|password)/i.test(password)) {
    throw new Error('BOOTSTRAP_ADMIN_PASSWORD must be a unique password of at least 16 characters.');
  }

  await mongoose.connect(config.MONGO_URI);
  const existingUser = await User.findOne({ email });
  if (existingUser && existingUser.role !== 'admin') {
    throw new Error('The requested email is already assigned to a non-administrator account.');
  }

  const passwordHash = await bcrypt.hash(password, 12);
  if (existingUser) {
    existingUser.passwordHash = passwordHash;
    existingUser.mustChangePassword = true;
    existingUser.isActive = true;
    existingUser.authVersion += 1;
    await existingUser.save();
    console.log('Administrator credentials rotated. Change the initial password after the next login.');
  } else {
    await User.create({
      name: 'Administrator',
      email,
      passwordHash,
      role: 'admin',
      organization: 'Security Operations Center',
      isActive: true,
      mustChangePassword: true
    });
    console.log('Initial administrator created. Change the initial password after the first login.');
  }
}

bootstrapAdmin()
  .catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : 'Administrator bootstrap failed.');
    process.exitCode = 1;
  })
  .finally(async () => {
    await mongoose.disconnect();
  });
