const express = require('express');
const router = express.Router();
const userController = require('../controllers/userController');
const { authenticate, authorize } = require('../middleware/auth');

router.get('/profile', authenticate, userController.getProfile.bind(userController));

router.get('/', authenticate, authorize('admin'), userController.getUsers.bind(userController));
router.get('/:userId', authenticate, authorize('admin'), userController.getUserById.bind(userController));
router.patch('/:userId', authenticate, authorize('admin'), userController.updateUser.bind(userController));
router.delete('/:userId', authenticate, authorize('admin'), userController.deleteUser.bind(userController));

module.exports = router;