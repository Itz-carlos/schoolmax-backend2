import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { createDatabase } from './db.js';
import { createAuthMiddleware } from './middleware/auth.js';
import { createAccessHelpers } from './utils/access.js';
import { createAuthRouter } from './routes/auth.js';
import { createDashboardRouter } from './routes/dashboard.js';
import { createUsersRouter } from './routes/users.js';
import { createStudentsRouter } from './routes/students.js';
import { createTeachersRouter } from './routes/teachers.js';
import { createClassesRouter } from './routes/classes.js';
import { createAttendanceRouter } from './routes/attendance.js';
import { createGradesRouter } from './routes/grades.js';
import { createFeesRouter } from './routes/fees.js';
import { createMemosRouter } from './routes/memos.js';
import { createMessagesRouter } from './routes/messages.js';

export function createApp(options = {}) {
  const dbPath =
    options.dbPath || process.env.DB_PATH || path.resolve(process.cwd(), 'data', 'schoolmax.db');
  const uploadDir =
    options.uploadDir || process.env.UPLOAD_DIR || path.resolve(process.cwd(), 'uploads');
  const jwtSecret =
    options.jwtSecret || process.env.JWT_SECRET || 'schoolmax-dev-secret-change-in-prod';

  const db = createDatabase(dbPath);
  const authMiddleware = createAuthMiddleware(db, jwtSecret);
  const access = createAccessHelpers(db);

  const app = express();
app.use(cors({ origin: "https://schoolmax-frontend.onrender.com", credentials: true }));
app.use(express.json());

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'schoolmax-api' });
  });

  app.use('/api/auth', createAuthRouter(db, jwtSecret, authMiddleware, access));
  app.use('/api/dashboard', createDashboardRouter(db, authMiddleware, access));
  app.use('/api/users', createUsersRouter(db, authMiddleware));
  app.use('/api/students', createStudentsRouter(db, authMiddleware, access));
  app.use('/api/teachers', createTeachersRouter(db, authMiddleware));
  app.use('/api/classes', createClassesRouter(db, authMiddleware, access));
  app.use('/api/attendance', createAttendanceRouter(db, authMiddleware, access));
  app.use('/api/grades', createGradesRouter(db, authMiddleware, access));
  app.use('/api/fees', createFeesRouter(db, authMiddleware, access));
  app.use('/api/memos', createMemosRouter(db, authMiddleware, access, path.join(uploadDir, 'memos')));
  app.use('/api/messages', createMessagesRouter(db, authMiddleware, path.join(uploadDir, 'messages')));

  // Serve built frontend in production if present
  const frontendDist = path.resolve(process.cwd(), '..', 'frontend', 'dist');
  if (fs.existsSync(frontendDist)) {
    app.use(express.static(frontendDist));
    app.get(/^(?!\/api).*/, (_req, res) => {
      res.sendFile(path.join(frontendDist, 'index.html'));
    });
  }

  app.use((err, _req, res, _next) => {
    console.error(err);
    res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
  });

  return { app, db };
}
