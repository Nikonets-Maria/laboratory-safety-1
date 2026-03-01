const jwt = require('jsonwebtoken');
const User = require('../models/User');
const config = require('../config');
const logger = require('../utils/logger');
const { 
    isValidEmail, 
    isValidPassword, 
    isValidUsername,
    sanitizeUser 
} = require('../utils/validation');

class AuthController {
    async register(req, res) {
        try {
            const { username, email, password, confirmPassword } = req.body;
            
            if (!username || !email || !password || !confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Все поля обязательны для заполнения'
                });
            }
            
            if (password !== confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Пароли не совпадают'
                });
            }
            
            if (!isValidUsername(username)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректное имя пользователя',
                    message: 'Имя должно содержать только буквы, цифры, точки и подчеркивания (3-30 символов)'
                });
            }
            
            if (!isValidEmail(email)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректный формат email'
                });
            }
            
            if (!isValidPassword(password)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректный пароль',
                    message: 'Пароль должен содержать минимум 8 символов, включая заглавные, строчные буквы, цифры и спецсимволы'
                });
            }
            
            const newUser = await User.create({
                username,
                email,
                password,
                role: 'user'
            });
            
            const accessToken = jwt.sign(
                {
                    userId: newUser.id,
                    username: newUser.username,
                    role: newUser.role,
                    email: newUser.email
                },
                config.jwtSecret,
                { expiresIn: config.jwtAccessExpiry }
            );
            
            const refreshToken = User.createRefreshToken(newUser.id);
            
            logger.security('USER_REGISTERED', newUser.id, req, {
                email: newUser.email,
                role: newUser.role
            });
            
            res.status(201).json({
                success: true,
                message: 'Регистрация успешна',
                user: sanitizeUser(newUser),
                tokens: {
                    accessToken,
                    refreshToken,
                    expiresIn: 900
                }
            });
            
        } catch (error) {
            logger.error('Ошибка регистрации', { error: error.message });
            
            if (error.message.includes('уже занят') || error.message.includes('уже зарегистрирован')) {
                return res.status(409).json({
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
    
    async login(req, res) {
        try {
            const { username, password } = req.body;
            
            if (!username || !password) {
                return res.status(400).json({
                    success: false,
                    error: 'Имя пользователя и пароль обязательны'
                });
            }
            
            const user = User.findByUsername(username);
            
            if (!user) {
                logger.security('LOGIN_FAILED', null, req, { 
                    username,
                    reason: 'USER_NOT_FOUND'
                });
                
                return res.status(401).json({
                    success: false,
                    error: 'Неверные учетные данные'
                });
            }
            
            const canAttempt = User.canAttemptLogin(user.id);
            if (!canAttempt.allowed) {
                logger.security('LOGIN_BLOCKED', user.id, req, {
                    reason: canAttempt.reason
                });
                
                if (canAttempt.reason === 'ACCOUNT_LOCKED') {
                    return res.status(403).json({
                        success: false,
                        error: 'Аккаунт временно заблокирован',
                        message: 'Слишком много неудачных попыток',
                        lockedUntil: canAttempt.lockedUntil
                    });
                }
                
                return res.status(429).json({
                    success: false,
                    error: 'Слишком много попыток входа',
                    message: `Подождите ${config.loginAttemptsWindow} минут`
                });
            }
            
            const isValid = await User.validatePassword(user, password);
            
            if (!isValid) {
                const attempts = User.addFailedAttempt(user.id, req.ip);
                
                logger.security('LOGIN_FAILED', user.id, req, {
                    reason: 'INVALID_PASSWORD',
                    attempts
                });
                
                return res.status(401).json({
                    success: false,
                    error: 'Неверные учетные данные'
                });
            }
            
            User.resetFailedAttempts(user.id);
            user.lastLogin = new Date().toISOString();
            
            const accessToken = jwt.sign(
                {
                    userId: user.id,
                    username: user.username,
                    role: user.role,
                    email: user.email
                },
                config.jwtSecret,
                { expiresIn: config.jwtAccessExpiry }
            );
            
            const refreshToken = User.createRefreshToken(user.id);
            
            User.addActiveSession(user.id, accessToken);
            
            logger.security('LOGIN_SUCCESS', user.id, req, {
                role: user.role,
                activeSessions: User.getActiveSessionsCount(user.id)
            });
            
            res.json({
                success: true,
                message: 'Вход выполнен успешно',
                user: sanitizeUser(user),
                tokens: {
                    accessToken,
                    refreshToken,
                    expiresIn: 900
                }
            });
            
        } catch (error) {
            logger.error('Ошибка входа', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    async refresh(req, res) {
        try {
            const { refreshToken } = req.body;
            
            if (!refreshToken) {
                return res.status(400).json({
                    success: false,
                    error: 'Требуется refresh token'
                });
            }
            
            const userId = User.validateRefreshToken(refreshToken);
            
            if (!userId) {
                logger.security('REFRESH_FAILED', null, req);
                
                return res.status(401).json({
                    success: false,
                    error: 'Недействительный refresh token'
                });
            }
            
            const user = User.findById(userId);
            
            if (!user || !user.isActive) {
                return res.status(401).json({
                    success: false,
                    error: 'Пользователь не найден или деактивирован'
                });
            }
            
            User.invalidateRefreshToken(refreshToken);
            
            const newAccessToken = jwt.sign(
                {
                    userId: user.id,
                    username: user.username,
                    role: user.role,
                    email: user.email
                },
                config.jwtSecret,
                { expiresIn: config.jwtAccessExpiry }
            );
            
            const newRefreshToken = User.createRefreshToken(user.id);
            
            logger.security('TOKENS_REFRESHED', user.id, req);
            
            res.json({
                success: true,
                message: 'Токены обновлены',
                tokens: {
                    accessToken: newAccessToken,
                    refreshToken: newRefreshToken,
                    expiresIn: 900
                }
            });
            
        } catch (error) {
            logger.error('Ошибка обновления токенов', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    async logout(req, res) {
        try {
            const { refreshToken } = req.body;
            
            if (refreshToken) {
                User.invalidateRefreshToken(refreshToken);
            }
            
            const authHeader = req.headers.authorization;
            if (authHeader) {
                const accessToken = authHeader.split(' ')[1];
                User.removeActiveSession(req.user.userId, accessToken);
            }
            
            logger.security('LOGOUT', req.user.userId, req);
            
            res.json({
                success: true,
                message: 'Выход выполнен успешно'
            });
            
        } catch (error) {
            logger.error('Ошибка при выходе', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    async logoutAll(req, res) {
        try {
            User.terminateAllSessions(req.user.userId);
            
            logger.security('LOGOUT_ALL', req.user.userId, req);
            
            res.json({
                success: true,
                message: 'Выполнен выход из всех устройств'
            });
            
        } catch (error) {
            logger.error('Ошибка при выходе из всех устройств', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
}

module.exports = new AuthController();