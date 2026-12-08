import { Request, Response } from 'express';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import { PasswordResetToken } from '../models/PasswordResetToken';
import { RefreshToken } from '../models/RefreshToken';
import { User } from '../models/User';
import { AuditLog } from '../models/AuditLog';
import { config } from '../config';
import { AuthRequest } from '../middleware/auth';
import { isPasswordResetEmailConfigured, sendPasswordResetEmail } from '../services/emailService';
import { hashResetToken, issuePasswordResetToken } from '../services/passwordResetService';

const REFRESH_TOKEN_TTL_DAYS = 30;
const ACCESS_TOKEN_EXPIRY = '24h';

const hashOpaqueToken = (token: string): string =>
  crypto.createHash('sha256').update(token).digest('hex');

const signAccessToken = (user: { _id: any; role: string; authVersion: number }): string =>
  jwt.sign(
    {
      id: user._id,
      role: user.role,
      authVersion: user.authVersion
    },
    config.JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );

const issueRefreshToken = async (
  user: { _id: any; authVersion: number },
  clientType: 'extension' | 'web' = 'web'
): Promise<string> => {
  const rawToken = crypto.randomBytes(48).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);
  await RefreshToken.create({
    userId: user._id,
    tokenHash: hashOpaqueToken(rawToken),
    authVersion: user.authVersion,
    clientType,
    expiresAt
  });
  return rawToken;
};

const serializeUser = (user: any) => ({
  id: user._id,
  name: user.name,
  email: user.email,
  role: user.role,
  organization: user.organization,
  mustChangePassword: user.mustChangePassword
});

const buildPasswordResetUrl = (token: string): string =>
  `${config.FRONTEND_URL}/reset-password#token=${encodeURIComponent(token)}`;

export const register = async (req: Request, res: Response): Promise<void> => {
  try {
    const { name, email, password, organization } = req.body;

    if (!name || !email || !password) {
      res.status(400).json({ error: 'Name, email, and password are required.' });
      return;
    }

    const trimmedName = String(name).trim();
    const normalizedEmail = String(email).trim().toLowerCase();
    const rawPassword = String(password);

    // Email format validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(normalizedEmail)) {
      res.status(400).json({ error: 'Invalid email address format.' });
      return;
    }

    // Password policy: minimum 8 characters
    if (rawPassword.length < 8) {
      res.status(400).json({
        error: 'Password must be at least 8 characters long.'
      });
      return;
    }

    const existingUser = await User.findOne({ email: normalizedEmail });
    if (existingUser) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(rawPassword, salt);

    // Security requirement: Registration strictly assigns role 'user'
    // Administrative privileges cannot be self-assigned during registration
    const newUser = await User.create({
      name: trimmedName,
      email: normalizedEmail,
      passwordHash,
      role: 'user',
      organization: organization ? String(organization).trim() : 'Standard Workspace',
      isActive: true
    });

    const clientType = req.body?.clientType === 'extension' ? 'extension' : 'web';
    const token = signAccessToken(newUser);
    const refreshToken = await issueRefreshToken(newUser, clientType);

    await AuditLog.create({
      userId: newUser._id,
      userEmail: newUser.email,
      action: 'USER_REGISTERED',
      resourceType: 'auth',
      details: { role: newUser.role, organization: newUser.organization }
    });

    res.status(201).json({
      message: 'Account registered successfully',
      token,
      refreshToken,
      expiresIn: ACCESS_TOKEN_EXPIRY,
      user: serializeUser(newUser)
    });
  } catch (error: any) {
    res.status(500).json({ error: 'Registration failed: ' + error.message });
  }
};

export const login = async (req: Request, res: Response): Promise<void> => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const user = await User.findOne({ email: normalizedEmail });
    
    // Generic authentication failure response to prevent account enumeration
    if (!user) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    if (!user.isActive) {
      res.status(403).json({ error: 'Your account has been deactivated. Please contact an administrator.' });
      return;
    }

    const isMatch = await bcrypt.compare(String(password), user.passwordHash);
    if (!isMatch) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const clientType = req.body?.clientType === 'extension' ? 'extension' : 'web';
    const token = signAccessToken(user);
    const refreshToken = await issueRefreshToken(user, clientType);

    await AuditLog.create({
      userId: user._id,
      userEmail: user.email,
      action: 'USER_LOGIN',
      resourceType: 'auth',
      details: { clientType }
    });

    res.status(200).json({
      message: 'Login successful',
      token,
      refreshToken,
      expiresIn: ACCESS_TOKEN_EXPIRY,
      user: serializeUser(user)
    });
  } catch (error: any) {
    res.status(500).json({ error: 'Login failed: ' + error.message });
  }
};

export const refreshSession = async (req: Request, res: Response): Promise<void> => {
  try {
    const rawRefreshToken = typeof req.body?.refreshToken === 'string'
      ? req.body.refreshToken.trim()
      : '';
    if (!/^[a-f0-9]{96}$/i.test(rawRefreshToken)) {
      res.status(401).json({ error: 'Invalid or missing refresh token.' });
      return;
    }

    const tokenHash = hashOpaqueToken(rawRefreshToken);
    const existingRecord = await RefreshToken.findOneAndDelete({
      tokenHash,
      expiresAt: { $gt: new Date() }
    });
    if (!existingRecord) {
      res.status(401).json({ error: 'Session expired or revoked. Please sign in again.' });
      return;
    }

    const user = await User.findById(existingRecord.userId);
    if (!user || !user.isActive || user.authVersion !== existingRecord.authVersion) {
      await RefreshToken.deleteMany({ userId: existingRecord.userId });
      res.status(401).json({ error: 'Session invalidated. Please sign in again.' });
      return;
    }

    const nextRefreshToken = await issueRefreshToken(user, existingRecord.clientType);
    const nextAccessToken = signAccessToken(user);

    res.status(200).json({
      token: nextAccessToken,
      refreshToken: nextRefreshToken,
      expiresIn: ACCESS_TOKEN_EXPIRY,
      user: serializeUser(user)
    });
  } catch {
    res.status(500).json({ error: 'Unable to refresh authentication session.' });
  }
};

export const logout = async (req: Request, res: Response): Promise<void> => {
  try {
    const rawRefreshToken = typeof req.body?.refreshToken === 'string'
      ? req.body.refreshToken.trim()
      : '';
    let userId: mongoose.Types.ObjectId | undefined;

    if (/^[a-f0-9]{96}$/i.test(rawRefreshToken)) {
      const removed = await RefreshToken.findOneAndDelete({
        tokenHash: hashOpaqueToken(rawRefreshToken)
      });
      if (removed) userId = removed.userId;
    }

    const authHeader = req.headers.authorization;
    if (!userId && authHeader && authHeader.startsWith('Bearer ')) {
      try {
        const decoded = jwt.verify(authHeader.split(' ')[1], config.JWT_SECRET) as { id?: string };
        if (decoded?.id && mongoose.Types.ObjectId.isValid(decoded.id)) {
          userId = new mongoose.Types.ObjectId(decoded.id);
        }
      } catch {
        // Ignore expired access tokens during explicit logout
      }
    }

    if (userId) {
      const user = await User.findById(userId).select('email');
      if (user) {
        await AuditLog.create({
          userId: user._id,
          userEmail: user.email,
          action: 'USER_LOGOUT',
          resourceType: 'auth'
        }).catch(() => undefined);
      }
    }

    res.status(200).json({ message: 'Signed out successfully.' });
  } catch {
    res.status(500).json({ error: 'Logout failed.' });
  }
};

export const getMe = async (req: AuthRequest, res: Response): Promise<void> => {
  if (!req.user) {
    res.status(401).json({ error: 'Not authenticated' });
    return;
  }

  res.status(200).json({
    user: {
      id: req.user._id,
      name: req.user.name,
      email: req.user.email,
      role: req.user.role,
      organization: req.user.organization,
      mustChangePassword: req.user.mustChangePassword
    }
  });
};

export const changePassword = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
      res.status(400).json({ error: 'Current and new passwords are required.' });
      return;
    }
    if (newPassword.length < 12 || Buffer.byteLength(newPassword, 'utf8') > 72) {
      res.status(400).json({ error: 'New password must be at least 12 characters and no more than 72 UTF-8 bytes.' });
      return;
    }
    if (!req.user || !(await bcrypt.compare(currentPassword, req.user.passwordHash))) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }
    if (currentPassword === newPassword) {
      res.status(400).json({ error: 'New password must be different from the current password.' });
      return;
    }

    req.user.passwordHash = await bcrypt.hash(newPassword, 12);
    req.user.mustChangePassword = false;
    req.user.authVersion += 1;
    await req.user.save();
    await PasswordResetToken.deleteMany({ userId: req.user._id });
    await RefreshToken.deleteMany({ userId: req.user._id });

    await AuditLog.create({
      userId: req.user._id,
      userEmail: req.user.email,
      action: 'PASSWORD_CHANGED',
      resourceType: 'auth'
    });

    const token = signAccessToken(req.user);
    const refreshToken = await issueRefreshToken(req.user, 'web');
    res.status(200).json({ message: 'Password changed successfully.', token, refreshToken });
  } catch (error: any) {
    res.status(500).json({ error: 'Password change failed: ' + error.message });
  }
};

export const requestPasswordReset = async (req: Request, res: Response): Promise<void> => {
  const normalizedEmail = typeof req.body.email === 'string'
    ? req.body.email.trim().toLowerCase()
    : '';
  if (
    normalizedEmail.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)
  ) {
    res.status(400).json({ error: 'Enter a valid email address.' });
    return;
  }

  if (!isPasswordResetEmailConfigured()) {
    res.status(503).json({
      error: 'Email password reset is not configured. Contact an administrator for a reset link.'
    });
    return;
  }

  try {
    const user = await User.findOne({ email: normalizedEmail, isActive: true });
    if (!user) {
      res.status(202).json({
        message: 'If an active account matches that email, reset instructions will be sent. If no email arrives, contact an administrator.'
      });
      return;
    }

    const { token } = await issuePasswordResetToken(user._id, user.authVersion);
    try {
      await sendPasswordResetEmail(normalizedEmail, buildPasswordResetUrl(token));
    } catch (error) {
      await PasswordResetToken.deleteOne({ userId: user._id, tokenHash: hashResetToken(token) });
      try {
        await AuditLog.create({
          userId: user._id,
          userEmail: user.email,
          action: 'PASSWORD_RESET_EMAIL_FAILED',
          resourceType: 'auth'
        });
      } catch (auditError) {
        console.error(
          'Password reset delivery failure could not be added to the audit log.',
          auditError instanceof Error ? auditError.name : 'Unknown error'
        );
      }
      console.error(
        'Password reset email delivery failed.',
        error instanceof Error ? error.name : 'Unknown error'
      );
      res.status(202).json({
        message: 'If an active account matches that email, reset instructions will be sent. If no email arrives, contact an administrator.'
      });
      return;
    }

    try {
      await AuditLog.create({
        userId: user._id,
        userEmail: user.email,
        action: 'PASSWORD_RESET_EMAIL_SENT',
        resourceType: 'auth'
      });
    } catch (error) {
      console.error(
        'Password reset email was sent but its audit event could not be stored.',
        error instanceof Error ? error.name : 'Unknown error'
      );
    }

    res.status(202).json({
      message: 'If an active account matches that email, reset instructions will be sent. If no email arrives, contact an administrator.'
    });
  } catch {
    res.status(500).json({ error: 'Unable to process the password reset request.' });
  }
};

export const completePasswordReset = async (req: Request, res: Response): Promise<void> => {
  const { token, newPassword } = req.body;
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/i.test(token)) {
    res.status(400).json({ error: 'The reset link is invalid or expired.' });
    return;
  }
  if (
    typeof newPassword !== 'string' ||
    newPassword.length < 12 ||
    Buffer.byteLength(newPassword, 'utf8') > 72
  ) {
    res.status(400).json({ error: 'New password must be at least 12 characters and no more than 72 UTF-8 bytes.' });
    return;
  }

  try {
    const tokenHash = hashResetToken(token);
    const resetToken = await PasswordResetToken.findOne({
      tokenHash,
      expiresAt: { $gt: new Date() }
    });
    if (!resetToken) {
      res.status(400).json({ error: 'The reset link is invalid or expired.' });
      return;
    }

    const user = await User.findById(resetToken.userId);
    if (!user || !user.isActive || user.authVersion !== resetToken.authVersion) {
      await PasswordResetToken.deleteOne({ _id: resetToken._id });
      res.status(400).json({ error: 'The reset link is invalid or expired.' });
      return;
    }
    if (await bcrypt.compare(newPassword, user.passwordHash)) {
      res.status(400).json({ error: 'Choose a password different from your current password.' });
      return;
    }

    const consumedToken = await PasswordResetToken.findOneAndDelete({
      _id: resetToken._id,
      expiresAt: { $gt: new Date() }
    });
    if (!consumedToken) {
      res.status(400).json({ error: 'The reset link is invalid or expired.' });
      return;
    }

    user.passwordHash = await bcrypt.hash(newPassword, 12);
    user.mustChangePassword = false;
    user.authVersion += 1;
    await user.save();
    await PasswordResetToken.deleteMany({ userId: user._id });
    await RefreshToken.deleteMany({ userId: user._id });
    try {
      await AuditLog.create({
        userId: user._id,
        userEmail: user.email,
        action: 'PASSWORD_RESET_COMPLETED',
        resourceType: 'auth'
      });
    } catch (error) {
      console.error(
        'Password reset completed but its audit event could not be stored.',
        error instanceof Error ? error.name : 'Unknown error'
      );
    }

    res.status(200).json({ message: 'Password reset successfully. Sign in with your new password.' });
  } catch {
    res.status(500).json({ error: 'Unable to reset the password.' });
  }
};

export const createAdminPasswordResetLink = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    const targetUser = await User.findById(req.params.id);
    if (!targetUser || !targetUser.isActive) {
      res.status(404).json({ error: 'Active user not found.' });
      return;
    }
    if (req.user?._id.equals(targetUser._id)) {
      res.status(400).json({ error: 'Use the Change Password page to update your own password.' });
      return;
    }

    targetUser.authVersion += 1;
    await RefreshToken.deleteMany({ userId: targetUser._id });
    const { token, expiresAt } = await issuePasswordResetToken(targetUser._id, targetUser.authVersion);
    try {
      await targetUser.save();
    } catch (error) {
      await PasswordResetToken.deleteOne({ userId: targetUser._id, tokenHash: hashResetToken(token) });
      throw error;
    }

    try {
      await AuditLog.create({
        userId: req.user?._id,
        userEmail: req.user?.email || 'admin@local',
        action: 'ADMIN_PASSWORD_RESET_LINK_CREATED',
        resourceType: 'user_management',
        resourceId: targetUser._id.toString(),
        details: { targetUserEmail: targetUser.email }
      });
    } catch (error) {
      console.error(
        'Admin password reset link was generated but its audit event could not be stored.',
        error instanceof Error ? error.name : 'Unknown error'
      );
    }

    res.status(201).json({
      resetUrl: buildPasswordResetUrl(token),
      expiresAt
    });
  } catch {
    res.status(500).json({ error: 'Unable to create the password reset link.' });
  }
};

// Admin user management: list users
export const getAllUsers = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const users = await User.find()
      .select('-passwordHash')
      .sort({ createdAt: -1 });

    res.status(200).json({ users });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve users: ' + err.message });
  }
};

// Admin user management: update user role or status
export const updateUserRole = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const targetUserId = req.params.id;
    const { role, isActive } = req.body;

    const targetUser = await User.findById(targetUserId);
    if (!targetUser) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    const allowedRoles = ['user', 'analyst', 'admin', 'investigator'];
    if (role !== undefined && !allowedRoles.includes(role)) {
      res.status(400).json({ error: 'Role must be user, analyst, investigator, or admin.' });
      return;
    }
    if (isActive !== undefined && typeof isActive !== 'boolean') {
      res.status(400).json({ error: 'isActive must be a boolean value.' });
      return;
    }
    if (role === undefined && isActive === undefined) {
      res.status(400).json({ error: 'Provide a valid role or isActive update.' });
      return;
    }

    const removingActiveAdmin = targetUser.role === 'admin' &&
      ((role !== undefined && role !== 'admin') || isActive === false);
    if (removingActiveAdmin) {
      const activeAdminsRemaining = await User.countDocuments({
        _id: { $ne: targetUser._id },
        role: 'admin',
        isActive: true
      });
      if (activeAdminsRemaining === 0) {
        res.status(400).json({ error: 'At least one active administrator must remain.' });
        return;
      }
    }

    const previousRole = targetUser.role;
    if (role !== undefined) targetUser.role = role;
    if (typeof isActive === 'boolean') {
      targetUser.isActive = isActive;
    }

    await targetUser.save();
    if (isActive === false) {
      await RefreshToken.deleteMany({ userId: targetUser._id });
    }

    await AuditLog.create({
      userId: req.user?._id,
      userEmail: req.user?.email || 'admin@local',
      action: 'USER_ROLE_UPDATED',
      resourceType: 'user_management',
      resourceId: targetUser._id.toString(),
      details: {
        targetUserEmail: targetUser.email,
        previousRole,
        newRole: targetUser.role,
        isActive: targetUser.isActive
      }
    });

    res.status(200).json({
      message: 'User updated successfully',
      user: {
        id: targetUser._id,
        name: targetUser.name,
        email: targetUser.email,
        role: targetUser.role,
        organization: targetUser.organization,
        isActive: targetUser.isActive
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update user: ' + err.message });
  }
};

// Admin & Analyst: Real Audit Logs from MongoDB
export const getAuditLogs = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const page = parseInt(req.query.page as string) || 1;
    const limit = parseInt(req.query.limit as string) || 30;
    const action = req.query.action as string;

    const query: any = {};
    if (action && action !== 'ALL') {
      query.action = action;
    }

    const total = await AuditLog.countDocuments(query);
    const logs = await AuditLog.find(query)
      .sort({ timestamp: -1 })
      .skip((page - 1) * limit)
      .limit(limit);

    res.status(200).json({
      logs,
      pagination: {
        total,
        page,
        limit,
        pages: Math.ceil(total / limit)
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve audit logs: ' + err.message });
  }
};
