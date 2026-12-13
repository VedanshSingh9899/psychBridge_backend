function emailValidator(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
}

function phoneNo(phoneNo){
    const phoneRegex = /^\d{10}$/;
}

function normalizeRole(role) {
  return String(role || '').trim().toLowerCase();
}

function requireField(value, fieldName) {
  if (value === undefined || value === null || value === '') {
    throw authError(400, 'VALIDATION_ERROR', `${fieldName} is required`);
  }
}

function sanitizeUser(user, roles = []) {
  return {
    user_id: user.user_id,
    institute_id: user.institute_id,
    email: user.email,
    phone: user.phone,
    status: user.status,
    roles,
    created_at: user.created_at,
  };
}

function authError(statusCode, code, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  error.code = code;
  return error;
}

export { emailValidator, phoneNo, normalizeRole, requireField, sanitizeUser, authError };