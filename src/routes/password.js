const express = require('express');
const router = express.Router();
const passwordController = require('../controllers/passwordController');
const { authenticate } = require('../middleware/auth');
const { passwordResetLimiter } = require('../middleware/rateLimit');

// Публичные маршруты
router.post('/forgot', passwordResetLimiter, passwordController.forgotPassword.bind(passwordController));
router.post('/reset', passwordResetLimiter, passwordController.resetPassword.bind(passwordController));

// Защищенные маршруты
router.post('/change', authenticate, passwordController.changePassword.bind(passwordController));

module.exports = router;