// src/routes/avatar.routes.js
// Routes just wire URLs to controllers + attach middlewares.
// No logic here either.

import { Router } from 'express';
import multer from 'multer';
import * as avatarController from '../controllers/avatar.controller.js';
import { authenticate } from '../middlewares/auth.middleware.js';

const router = Router();

// Multer config: keep file in memory as Buffer, don't touch disk yet.
// The service decides what to do with it (save locally or ship to S3).
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp'];
    allowed.includes(file.mimetype)
      ? cb(null, true)
      : cb(new Error('Only JPEG, PNG, WebP allowed'));
  },
});

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function requireAvatarOwner(req, res, next) {
  const userId = req.params.userId;
  const authenticatedUserId = req.user?.user_id;

  if (!UUID_PATTERN.test(userId)) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_USER_ID', message: 'userId must be a UUID' },
    });
  }

  if (authenticatedUserId !== userId) {
    return res.status(404).json({
      success: false,
      error: { code: 'NOT_FOUND', message: 'Avatar not found' },
    });
  }

  return next();
}

// Keep the literal jobs route before /:userId so Express does not treat
// "jobs" as a user id.
router.get('/jobs/:jobId/status', authenticate, avatarController.getJobStatus);
router.post('/:userId', authenticate, requireAvatarOwner, upload.single('avatar'), avatarController.uploadAvatar);
router.get('/:userId', authenticate, requireAvatarOwner, avatarController.getAvatar);
router.delete('/:userId', authenticate, requireAvatarOwner, avatarController.deleteAvatar);

export default router;