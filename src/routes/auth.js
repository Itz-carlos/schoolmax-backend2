import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { parsePermissions, signToken } from '../middleware/auth.js';

export function createAuthRouter(db, jwtSecret, authMiddleware, access) {
  const router = Router();
  const { requireAuth } = authMiddleware;

  function buildUserProfile(user) {
    const profile = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      permissions: parsePermissions(user),
      isActive: Boolean(user.is_active)
    };

    if (user.role === 'teacher') {
      profile.teacher = access.getTeacherByUserId(user.id);
    } else if (user.role === 'student') {
      profile.student = access.getStudentByUserId(user.id);
    } else if (user.role === 'parent') {
      profile.children = db
        .prepare(
          `SELECT s.id, s.student_code, s.admission_number, s.grade_level, s.section, u.name, u.email, ps.relationship
           FROM parent_students ps
           JOIN students s ON s.id = ps.student_id
           LEFT JOIN users u ON u.id = s.user_id
           WHERE ps.parent_user_id = ?
           ORDER BY s.id`
        )
        .all(user.id);
    }
    return profile;
  }

  /**
   * Sign in using either Email OR School Admission Number / Student Code.
   */
  router.post('/login', (req, res) => {
    const identifier = String(req.body?.identifier || req.body?.email || req.body?.admissionNumber || '').trim();
    const password = String(req.body?.password || '');

    if (!identifier || !password) {
      return res.status(400).json({ error: 'Admission number (or email) and password are required' });
    }

    let user = db
      .prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
      .get(identifier);

    if (!user) {
      const student = db
        .prepare(
          `SELECT s.user_id
           FROM students s
           WHERE UPPER(s.admission_number) = UPPER(?) OR UPPER(s.student_code) = UPPER(?)`
        )
        .get(identifier, identifier);

      if (student && !student.user_id) {
        return res.status(403).json({
          error: 'This admission number does not have an active portal account yet. Please create an account first.',
          needsRegistration: true
        });
      }

      if (student && student.user_id) {
        user = db.prepare('SELECT * FROM users WHERE id = ?').get(student.user_id);
      }
    }

    if (!user || !bcrypt.compareSync(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (!user.is_active) {
      return res.status(403).json({ error: 'Your account has been deactivated. Contact an administrator.' });
    }

    const token = signToken(user, jwtSecret);
    return res.json({
      token,
      user: buildUserProfile(user)
    });
  });

  /**
   * Lightweight admission-number lookup for registration UX without leaking PII.
   */
  router.post('/check-admission', (req, res) => {
    const admissionNumber = String(req.body?.admissionNumber || '').trim().toUpperCase();
    if (!admissionNumber) {
      return res.status(400).json({ error: 'Admission number is required' });
    }
    const student = db
      .prepare(
        `SELECT id, user_id, admission_number, grade_level, section
         FROM students
         WHERE UPPER(admission_number) = ? OR UPPER(student_code) = ?`
      )
      .get(admissionNumber, admissionNumber);

    if (!student) {
      return res.json({ found: false, hasAccount: false });
    }

    return res.json({
      found: true,
      hasAccount: Boolean(student.user_id),
      admissionNumber: student.admission_number,
      gradeLevel: student.grade_level,
      section: student.section
    });
  });

  /**
   * Create a student portal account (claiming an existing pre-admitted record by admissionNumber,
   * or creating a new student admission record if no admission record exists yet).
   */
  router.post('/register', (req, res) => {
    console.log("register keys:", Object.keys(req.body || {}), req.headers['content-type']);
    const name = String(req.body.fullName || req.body.name || '').trim();
    const email = String(req.body.email || req.body.mail || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const admissionNumberRaw = String(req.body?.admissionNumber || '').trim().toUpperCase();
    const gradeLevel = String(req.body?.gradeLevel || 'Grade 9').trim();
    const section = String(req.body?.section || 'A').trim();

    if (!name || !email || password.length < 6){ 
       return res.status(400).json({
       error: 'DEBUG-v2 name:' + name.length + ' email:' + email.length + ' pw:' + password.lengthchanges
      });
    }

    const existingEmail = db.prepare('SELECT id FROM users WHERE LOWER(email) = ?').get(email);
    if (existingEmail) {
      return res.status(409).json({
        error: 'An account with this email is already created. Please sign in instead.',
        accountExists: true
      });
    }

    const existingStudent = admissionNumberRaw
      ? db
          .prepare(
            'SELECT * FROM students WHERE UPPER(admission_number) = ? OR UPPER(student_code) = ?'
          )
          .get(admissionNumberRaw, admissionNumberRaw)
      : null;

    if (existingStudent && existingStudent.user_id) {
      return res.status(409).json({
        error: 'An account for this school admission number is already created. Please sign in instead.',
        accountExists: true
      });
    }

    const passwordHash = bcrypt.hashSync(password, 10);
    db.exec('BEGIN;');
    try {
      const userResult = db
        .prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)')
        .run(name, email, passwordHash, 'student');
      const userId = Number(userResult.lastInsertRowid);

      if (existingStudent) {
        // Claim the pre-admitted student profile
        db.prepare('UPDATE students SET user_id = ? WHERE id = ?').run(userId, existingStudent.id);
      } else {
        const studentCode = `STU-2026-${String(userId).padStart(3, '0')}`;
        const admissionNumber = admissionNumberRaw || `ADM-2026-${String(userId).padStart(3, '0')}`;
        db.prepare(
          `INSERT INTO students (user_id, student_code, admission_number, grade_level, section, status)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).run(userId, studentCode, admissionNumber, gradeLevel, section, 'active');
      }

      db.exec('COMMIT;');

      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
      const token = signToken(user, jwtSecret);
      return res.status(201).json({
        token,
        user: buildUserProfile(user)
      });
    } catch (err) {
      db.exec('ROLLBACK;');
      return res.status(500).json({ error: err.message });
    }
  });

  router.get('/me', requireAuth, (req, res) => {
    return res.json({ user: buildUserProfile(req.user) });
  });

  router.post('/change-password', requireAuth, (req, res) => {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (!bcrypt.compareSync(currentPassword, user.password_hash)) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const newHash = bcrypt.hashSync(newPassword, 10);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, req.user.id);
    return res.json({ message: 'Password updated successfully' });
  });

  return router;
}
