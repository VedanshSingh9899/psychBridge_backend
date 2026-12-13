import { isTokenBlacklisted, verifyAccessToken } from '../utils/jwt.js';

function authError(res, statusCode, code, message) {
  return res.status(statusCode).json({
    success: false,
    error: {
      code,
      message,
    },
  });
}

export async function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return authError(res, 401, 'NOT_AUTHENTICATED', 'Bearer token is required');
  }

  try {
    if (await isTokenBlacklisted(token)) {
      return authError(res, 401, 'TOKEN_BLACKLISTED', 'Token is no longer valid');
    }

    req.user = verifyAccessToken(token);
    req.token = token;
    return next();
  } catch (err) {
    return authError(res, 401, 'INVALID_TOKEN', 'Invalid or expired token');
  }
}

export function authorize(...allowedRoles) {
  return (req, res, next) => {
    const userRoles = req.user?.roles || [];
    const allowed = allowedRoles.some((role) => userRoles.includes(role));

    if (!allowed) {
      return authError(res, 403, 'FORBIDDEN', 'You do not have permission');
    }

    return next();
  };
}

export function requireSameInstitute(req, res, next) {
  // Use this later on institute-scoped routes. Example:
  // router.get('/:instituteId/students', authenticate, requireSameInstitute, ...)
  if (!req.params.instituteId) {
    return next();
  }

  if (req.user?.institute_id !== req.params.instituteId) {
    return authError(res, 403, 'INSTITUTE_FORBIDDEN', 'Institute access denied');
  }

  return next();
}