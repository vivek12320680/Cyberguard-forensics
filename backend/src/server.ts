import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import mongoose from 'mongoose';
import { config } from './config';
import { PasswordResetToken } from './models/PasswordResetToken';
import { RefreshToken } from './models/RefreshToken';
import apiRoutes from './routes/apiRoutes';
import { seedDemoDataIfNeeded } from './utils/seedData';

const app = express();
app.set('trust proxy', 1);

// Security Headers via Helmet
app.use(
  helmet({
    contentSecurityPolicy: false, // Handled per route / allows embedded report rendering
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' }
  })
);

const configuredCors = process.env.CORS_ORIGINS?.trim();
const allowedOrigins = configuredCors && configuredCors !== '*'
  ? configuredCors.split(',').map((origin) => origin.trim()).filter(Boolean)
  : null;

app.use(cors({
  origin: allowedOrigins
    ? (origin, callback) => {
        if (!origin || origin.startsWith('chrome-extension://') || allowedOrigins.includes(origin)) {
          callback(null, true);
        } else {
          callback(new Error('Origin not allowed by CORS'));
        }
      }
    : '*',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Health Check
app.get('/health', (req: Request, res: Response) => {
  res.json({
    status: 'healthy',
    service: 'email-forensics-backend',
    database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
    timestamp: new Date().toISOString()
  });
});

// Mount API routes
app.use('/api', apiRoutes);

// Global Error Handler
app.use((err: any, req: Request, res: Response, next: NextFunction) => {
  console.error('Unhandled Server Error:', err);
  res.status(500).json({
    error: 'Internal Server Error',
    message: err.message || 'An unexpected error occurred'
  });
});

// Connect to MongoDB and start server
async function startServer() {
  try {
    console.log(`Connecting to MongoDB at: ${config.MONGO_URI}...`);
    await mongoose.connect(config.MONGO_URI);
    await PasswordResetToken.createIndexes();
    await RefreshToken.createIndexes();
    console.log('MongoDB successfully connected.');

    // Demo accounts and fixture data are created only when explicitly enabled outside production.
    await seedDemoDataIfNeeded();

    app.listen(config.PORT, () => {
      console.log(`Email Forensics Backend Server running on port ${config.PORT}`);
      console.log(`API endpoints accessible at: http://localhost:${config.PORT}/api`);
    });
  } catch (error) {
    console.error('Failed to connect to database or start server:', error);
    process.exit(1);
  }
}

startServer();
