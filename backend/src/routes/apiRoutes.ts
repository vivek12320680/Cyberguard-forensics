import { Router } from 'express';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import { authenticateJWT, requireRole } from '../middleware/auth';
import * as authCtrl from '../controllers/authController';
import * as analysisCtrl from '../controllers/analysisController';
import * as caseCtrl from '../controllers/caseController';
import * as intelCtrl from '../controllers/intelController';
import * as reportCtrl from '../controllers/reportController';
import * as dashCtrl from '../controllers/dashboardController';
import * as aiCtrl from '../controllers/aiController';

const router = Router();
const upload = multer({ limits: { fileSize: 25 * 1024 * 1024 } }); // 25 MB max

// Rate Limiters for Brute Force & Abuse Protection
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50,
  message: { error: 'Too many authentication attempts. Please try again after 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false
});

const passwordResetRequestLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many password reset requests. Try again later.' },
  standardHeaders: true,
  legacyHeaders: false
});

const passwordResetCompletionLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: 'Too many password reset attempts. Try again later.' },
  standardHeaders: true,
  legacyHeaders: false
});

const scanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Scan request rate limit exceeded. Please wait a few minutes before submitting more emails.' },
  standardHeaders: true,
  legacyHeaders: false
});

// Auth
router.post('/auth/register', authLimiter, authCtrl.register);
router.post('/auth/login', authLimiter, authCtrl.login);
router.post('/auth/refresh', authLimiter, authCtrl.refreshSession);
router.post('/auth/logout', authCtrl.logout);
router.post('/auth/forgot-password', passwordResetRequestLimiter, authCtrl.requestPasswordReset);
router.post('/auth/reset-password', passwordResetCompletionLimiter, authCtrl.completePasswordReset);
router.get('/auth/me', authenticateJWT, authCtrl.getMe);
router.post('/auth/change-password', authenticateJWT, authCtrl.changePassword);

// Admin User Management & Audit Logs
router.get('/admin/users', authenticateJWT, requireRole('admin'), authCtrl.getAllUsers);
router.patch('/admin/users/:id/role', authenticateJWT, requireRole('admin'), authCtrl.updateUserRole);
router.post('/admin/users/:id/password-reset', authenticateJWT, requireRole('admin'), authCtrl.createAdminPasswordResetLink);
router.get('/admin/audit-logs', authenticateJWT, requireRole('admin', 'analyst'), authCtrl.getAuditLogs);
router.get('/admin/system-health', authenticateJWT, requireRole('admin'), dashCtrl.getSystemHealth);

// Analyses (Available to Regular Users, Analysts, and Admins with Ownership Enforced)
router.post('/analyses/raw', authenticateJWT, scanLimiter, analysisCtrl.analyzeRawEmail);
router.post('/analyses/upload', authenticateJWT, scanLimiter, upload.single('file'), analysisCtrl.analyzeEmailFile);
router.get('/analyses', authenticateJWT, analysisCtrl.getAnalyses);
router.get('/analyses/:id', authenticateJWT, analysisCtrl.getAnalysisById);
router.delete('/analyses/:id', authenticateJWT, analysisCtrl.deleteAnalysis);
router.get('/analyses/:id/verify-hash', authenticateJWT, analysisCtrl.verifyEvidenceHash);

// Forensic workspaces are restricted to Analysts and Administrators.
router.post('/cases', authenticateJWT, requireRole('analyst'), caseCtrl.createCase);
router.get('/cases', authenticateJWT, requireRole('analyst'), caseCtrl.getCases);
router.get('/cases/:id', authenticateJWT, requireRole('analyst'), caseCtrl.getCaseById);
router.patch('/cases/:id', authenticateJWT, requireRole('analyst'), caseCtrl.updateCase);
router.post('/cases/:id/notes', authenticateJWT, requireRole('analyst'), caseCtrl.addCaseNote);

// Intelligence & Correlation
router.post('/intel/ip', authenticateJWT, requireRole('analyst'), intelCtrl.queryIpIntel);
router.get('/intel/correlation-graph', authenticateJWT, requireRole('analyst'), intelCtrl.getCorrelationGraph);

// Reports
router.get('/reports/:id/pdf', authenticateJWT, reportCtrl.generateForensicReportPdf);

// Dashboard
router.get('/dashboard/stats', authenticateJWT, dashCtrl.getDashboardStats);

// AI Investigator
router.post('/ai/ask', authenticateJWT, aiCtrl.askAiInvestigator);

export default router;
