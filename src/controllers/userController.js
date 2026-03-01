const User = require('../models/User');
const logger = require('../utils/logger');
const { sanitizeUser } = require('../utils/validation');

class UserController {
    getProfile(req, res) {
        try {
            const user = User.findById(req.user.userId);
            
            if (!user) {
                return res.status(404).json({
                    success: false,
                    error: 'Пользователь не найден'
                });
            }
            
            logger.info('Profile accessed', { userId: req.user.userId });
            
            res.json({
                success: true,
                user: sanitizeUser(user),
                activeSessions: User.getActiveSessionsCount(user.id)
            });
            
        } catch (error) {
            logger.error('Ошибка получения профиля', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    getUsers(req, res) {
        try {
            const page = parseInt(req.query.page) || 1;
            const limit = parseInt(req.query.limit) || 10;
            
            const users = User.getUsers(page, limit);
            const total = User.users.length;
            
            logger.info('Users list accessed', { 
                adminId: req.user.userId,
                page, 
                limit 
            });
            
            res.json({
                success: true,
                users,
                pagination: {
                    page,
                    limit,
                    total,
                    pages: Math.ceil(total / limit)
                }
            });
            
        } catch (error) {
            logger.error('Ошибка получения списка пользователей', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    getUserById(req, res) {
        try {
            const userId = parseInt(req.params.userId);
            const user = User.findById(userId);
            
            if (!user) {
                return res.status(404).json({
                    success: false,
                    error: 'Пользователь не найден'
                });
            }
            
            res.json({
                success: true,
                user: sanitizeUser(user)
            });
            
        } catch (error) {
            logger.error('Ошибка получения пользователя', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    updateUser(req, res) {
        try {
            const userId = parseInt(req.params.userId);
            const { role, isActive } = req.body;
            
            const updatedUser = User.updateUser(userId, { role, isActive });
            
            logger.security('USER_UPDATED_BY_ADMIN', req.user.userId, req, {
                targetUserId: userId,
                updates: { role, isActive }
            });
            
            res.json({
                success: true,
                message: 'Пользователь обновлен',
                user: updatedUser
            });
            
        } catch (error) {
            logger.error('Ошибка обновления пользователя', { error: error.message });
            
            if (error.message === 'Пользователь не найден') {
                return res.status(404).json({
                    success: false,
                    error: error.message
                });
            }
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    deleteUser(req, res) {
        try {
            const userId = parseInt(req.params.userId);
            
            if (userId === req.user.userId) {
                return res.status(400).json({
                    success: false,
                    error: 'Нельзя удалить свой собственный аккаунт'
                });
            }
            
            const user = User.findById(userId);
            if (!user) {
                return res.status(404).json({
                    success: false,
                    error: 'Пользователь не найден'
                });
            }
            
            user.isActive = false;
            
            User.terminateAllSessions(userId);
            
            logger.security('USER_DELETED_BY_ADMIN', req.user.userId, req, {
                targetUserId: userId
            });
            
            res.json({
                success: true,
                message: 'Пользователь деактивирован'
            });
            
        } catch (error) {
            logger.error('Ошибка удаления пользователя', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
}

module.exports = new UserController();