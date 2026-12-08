import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config';
import { User, IUser } from '../models/User';

export interface AuthRequest extends Request {
  user?: IUser;
}

export const authenticateJWT = async (req: AuthRequest, res: Response, next: NextFunction): Promise<void> => {
  const authHeader = req.headers.authorization;
  let token: string | undefined;

  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.split(' ')[1];
  }

  if (!token) {
    res.status(401).json({ error: 'Authentication required. Missing Bearer token.' });
    return;
  }

  try {
    const decoded = jwt.verify(token, config.JWT_SECRET) as { id: string; authVersion?: number };
    const user = await User.findById(decoded.id);

    if (!user) {
      res.status(401).json({ error: 'User associated with token not found.' });
      return;
    }

    if (!user.isActive) {
      res.status(403).json({ error: 'Account has been deactivated. Contact an administrator.' });
      return;
    }

    if ((decoded.authVersion ?? 0) !== user.authVersion) {
      res.status(401).json({ error: 'Session expired. Please sign in again.' });
      return;
    }

    const requestPath = req.originalUrl.split('?')[0];
    if (
      user.mustChangePassword &&
      !(req.method === 'POST' && requestPath === '/api/auth/change-password') &&
      requestPath !== '/api/auth/me'
    ) {
      res.status(403).json({
        error: 'Password change required before using this account.',
        code: 'PASSWORD_CHANGE_REQUIRED'
      });
      return;
    }

    req.user = user;
    next();
  } catch (error: any) {
    if (error?.name === 'TokenExpiredError') {
      res.status(401).json({ error: 'Authorization token expired.', code: 'TOKEN_EXPIRED' });
      return;
    }
    res.status(403).json({ error: 'Invalid or expired authorization token.' });
    return;
  }
};

export const requireRole = (...roles: string[]) => {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const userRole = req.user.role?.toLowerCase();
    const normalizedRoles = roles.map((r) => r.toLowerCase());

    // 'admin' has superuser access, and 'investigator' is synonymous with 'analyst'
    const isAuthorized =
      normalizedRoles.includes(userRole) ||
      userRole === 'admin' ||
      (normalizedRoles.includes('analyst') && userRole === 'investigator');

    if (!isAuthorized) {
      res.status(403).json({
        error: 'Access denied',
        message: `This action requires one of the following roles: [${roles.join(', ')}]. Your current role is '${req.user.role}'.`
      });
      return;
    }

    next();
  };
};
