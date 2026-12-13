import bcrypt from 'bcryptjs';
import { pool } from '../../db/postgress.js';
import {
  blacklistToken,
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  verifyAccessToken,
} from '../../utils/jwt.js';
import logger from '../../utils/logger.js';
import {normalizeRole, requireField, sanitizeUser, authError} from '../../utils/validator.js'
import { sendOtpToEmail } from '../email/mailer.services.js';
import health from '../../core/health.js';
import { isPostgresAvailable } from '../../core/pgManager.js';

function ensurePostgres() {
  if (process.env.NODE_ENV === 'test') return;
  if (!isPostgresAvailable() || !health.isPostgresAvailable()) {
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
  }
}

function mapDbError(err) {
  if (err.statusCode) throw err;
  const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout|Connection terminated|Connection.*closed/i.test(err.message);
  if (isConnError) throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
  throw err;
}

const SALT_ROUNDS = 12;
const PUBLIC_ROLES = new Set(['admin', 'teacher', 'student']);

async function getRolesForUser(userId, client = pool) {
  const result = await client.query(
    `
      SELECT r.role_name
      FROM user_roles ur
      JOIN roles r ON r.role_id = ur.role_id
      WHERE ur.user_id = $1
      ORDER BY r.role_name
    `,
    [userId]
  );

  return result.rows.map((row) => row.role_name);
}

async function createTokens(user, roles) {
  const payload = {
    user_id: user.user_id,
    institute_id: user.institute_id,
    email: user.email,
    roles,
  };

  return {
    accessToken: signAccessToken(payload),
    refreshToken: signRefreshToken({
      user_id: user.user_id,
      token_type: 'refresh',
    }),
  };
}

async function createRoleProfile({ client, user, role, profile = {} }) {
  // These functions intentionally accept optional data. In the future, tighten
  // validation role-by-role when frontend forms and required fields are final.
  if (role === 'student') {
    return createStudentProfile({ client, user, profile });
  }

  if (role === 'teacher') {
    return createTeacherProfile({ client, user, profile });
  }

  if (role === 'admin') {
    return createAdminProfile({ client, user, profile });
  }

  return null;
}

async function createStudentProfile({ client, user, profile }) {
  // Available schema fields: program_id, roll_no.
  // If frontend does not send these yet, the student profile can still be
  // created with only user_id + institute_id and completed later.
  const result = await client.query(
    `
      INSERT INTO students (user_id, institute_id, program_id, roll_no)
      VALUES ($1, $2, $3, $4)
      ON CONFLICT (user_id) DO NOTHING
      RETURNING student_id
    `,
    [
      user.user_id,
      user.institute_id,
      profile.program_id || null,
      profile.roll_no || null,
    ]
  );

  return result.rows[0] || null;
}

async function createTeacherProfile({ client, user, profile }) {
  // Available schema field: department.
  // Keep it optional now; make it required later if teacher onboarding needs it.
  const result = await client.query(
    `
      INSERT INTO teachers (user_id, institute_id, department)
      VALUES ($1, $2, $3)
      ON CONFLICT (user_id) DO NOTHING
      RETURNING teacher_id
    `,
    [user.user_id, user.institute_id, profile.department || null]
  );

  return result.rows[0] || null;
}

async function createAdminProfile() {
  // Current SQL schema does not have an admins table.
  // Admin identity is represented by users + user_roles for now.
  return null;
}

export async function signup(body) {
  ensurePostgres();
  const {
    email,
    password,
    phone = null,
    institute_id,
    role,
    profile = {},
  } = body;

  requireField(email, 'email');
  requireField(password, 'password');
  requireField(institute_id, 'institute_id');
  requireField(role, 'role');

  const normalizedRole = normalizeRole(role);
  if (!PUBLIC_ROLES.has(normalizedRole)) {
    throw authError(400, 'INVALID_ROLE', 'Invalid role');
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const roleResult = await client.query(
      'SELECT role_id, role_name FROM roles WHERE role_name = $1',
      [normalizedRole]
    );

    if (roleResult.rowCount === 0) {
      throw authError(400, 'ROLE_NOT_FOUND', 'Role is not configured in database');
    }

    const existingUser = await client.query(
      'SELECT user_id FROM users WHERE email = $1',
      [email]
    );

    if (existingUser.rowCount > 0) {
      throw authError(409, 'EMAIL_ALREADY_EXISTS', 'Email is already registered');
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    const userResult = await client.query(
      `
        INSERT INTO users (institute_id, email, password_hash, phone)
        VALUES ($1, $2, $3, $4)
        RETURNING user_id, institute_id, email, phone, status, created_at
      `,
      [institute_id, email, passwordHash, phone]
    );

    const user = userResult.rows[0];

    await client.query(
      'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
      [user.user_id, roleResult.rows[0].role_id]
    );

    await createRoleProfile({
      client,
      user,
      role: normalizedRole,
      profile,
    });

    const roles = [normalizedRole];
    const tokens = await createTokens(user, roles);

    await client.query(
      'UPDATE users SET refresh_token = $1 WHERE user_id = $2',
      [tokens.refreshToken, user.user_id]
    );

    await client.query('COMMIT');

    return {
      user: sanitizeUser(user, roles),
      tokens,
    };
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch {}
    if (err.statusCode) throw err;
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout|Connection terminated/i.test(err.message);
    if (isConnError) throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
    if (err.code === '23503') {
      throw authError(400, 'INVALID_REFERENCE', 'Invalid institute_id or related reference');
    }
    throw authError(500, 'SIGNUP_FAILED', err.message);
  } finally {
    try { client.release(); } catch {}
  }
}

export async function login(body) {
  const { email, password } = body;
  const {accessToken, refreshToken} = body;
  // Only check postgres if falling back to DB auth (not token shortcut)
  const willUseDb = !accessToken && !refreshToken;
  // try jwt first using both token
try {
      try {
          const decoded = verifyAccessToken(accessToken);
          console.log("Decoded access token:", decoded);
          return {
          success: true,
          message: 'Access token is valid',
          user: sanitizeUser(decoded, decoded.roles),
          };
        }catch(err){
        logger.error("access_token is invalid")
      try{
          const decoded = verifyRefreshToken(refreshToken);
          console.log("Decoded refresh token:", decoded);
          return {
        success: true,
        message: 'Refresh token is valid',
        user: sanitizeUser(decoded, decoded.roles),
        RefreshToken: refreshToken,
          };
        }catch(err){
        logger.error("refresh_token is invalid")
        }
    }
  requireField(email, 'email');
  requireField(password, 'password');
  if (willUseDb) ensurePostgres();

  const result = await pool.query(
    `
    SELECT
        u.user_id,
        u.email,
        u.phone,
        u.status AS user_status,
        u.created_at,

        i.institute_id,
        i.name AS institute_name,
        i.type AS institute_type,

        ARRAY_AGG(r.role_name) AS roles
    FROM users u
    JOIN institutes i
        ON u.institute_id = i.institute_id
    LEFT JOIN user_roles ur
        ON u.user_id = ur.user_id
    LEFT JOIN roles r
        ON ur.role_id = r.role_id
    WHERE u.email = $1
    GROUP BY
        u.user_id,
        u.email,
        u.phone,
        u.status,
        u.created_at,
        i.institute_id,
        i.name,
        i.type;
    `,
    [email]
  );

  if (result.rowCount === 0) {
    throw authError(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
  }

  const user = result.rows[0];
  console.log("User fetched from database:", user);

  if (user.user_status !== 'active') {
    throw authError(403, 'USER_INACTIVE', 'User account is not active');
  }
  console.log(`Verifying password for user ${user.email}`);

    const client_pass = await pool.query(
      'SELECT password_hash FROM users WHERE email = $1',
      [email]
    );
  const pass = client_pass.rows[0];
  const isPasswordValid = await bcrypt.compare(password, pass.password_hash);
  console.log(`Password validation for user ${user.email}:`, isPasswordValid);
  if (!isPasswordValid) {
    throw authError(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
  }
  
  const tokens = await createTokens(user, user.roles);
  console.log(`Tokens created for user ${user.email}:`, tokens);
  await pool.query(
    'UPDATE users SET refresh_token = $1 WHERE user_id = $2',
    [tokens.refreshToken, user.user_id]
  );

  return {
    user: sanitizeUser(user, user.roles),
    tokens,
  };
  } catch (err) {
    if (err.statusCode) throw err;
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout|Connection terminated/i.test(err.message);
    if (isConnError) throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
    throw err;
  }
}

export async function refresh(body) {
  ensurePostgres();
  const { refreshToken } = body;

  requireField(refreshToken, 'refreshToken');

  let decoded;
  try {
    decoded = verifyRefreshToken(refreshToken);
  } catch (err) {
    throw authError(401, 'INVALID_REFRESH_TOKEN', 'Invalid refresh token');
  }
  const result = await pool.query(
    `
      SELECT user_id, institute_id, email, phone, status, created_at, refresh_token
      FROM users
      WHERE user_id = $1
    `,
    [decoded.user_id]
  );

  if (result.rowCount === 0) {
    throw authError(401, 'INVALID_REFRESH_TOKEN', 'Invalid refresh token');
  }

  const user = result.rows[0];

  if (user.status !== 'active' || user.refresh_token !== refreshToken) {
    throw authError(401, 'INVALID_REFRESH_TOKEN', 'Invalid refresh token');
  }

  const roles = await getRolesForUser(user.user_id);
  const tokens = await createTokens(user, roles);

  await pool.query(
    'UPDATE users SET refresh_token = $1 WHERE user_id = $2',
    [tokens.refreshToken, user.user_id]
  );

  return {
    user: sanitizeUser(user, roles),
    tokens,
  };
}

export async function logout({ userId, accessToken }) {
  // Allow logout even if DB down for token blacklist part, but refresh null needs DB
  try {
    if (accessToken) {
      await blacklistToken(accessToken);
    }
  } catch (e) {
    // if DB down, log but continue - token blacklist will fail, but we still try to clear refresh
    logger.warn(`[auth] blacklistToken failed: ${e.message}`);
    if (/ECONNREFUSED|ETIMEDOUT/i.test(e.message)) throw authError(503, 'SERVICE_UNAVAILABLE', 'Database temporarily unavailable');
    throw e;
  }
  ensurePostgres();
  try {
    await pool.query(
      'UPDATE users SET refresh_token = NULL WHERE user_id = $1',
      [userId]
    );
  } catch (e) {
    mapDbError(e);
  }
}

export async function getMe(userId) {
  ensurePostgres();
  const result = await pool.query(
    `
      SELECT user_id, institute_id, email, phone, status, created_at
      FROM users
      WHERE user_id = $1
    `,
    [userId]
  );

  if (result.rowCount === 0) {
    throw authError(404, 'USER_NOT_FOUND', 'User not found');
  }

  const roles = await getRolesForUser(userId);

  return {
    user: sanitizeUser(result.rows[0], roles),
  };
}

export async function forgotPassword(body) {
  const { requestPasswordReset } = await import('./password-reset.services.js');
  return requestPasswordReset(body);
}

export async function resetPassword(body) {
  const { verifyPasswordResetOtp } = await import('./password-reset.services.js');
  return verifyPasswordResetOtp(body);
}