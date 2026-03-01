const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const config = require('../config');
const logger = require('../utils/logger');
const { isValidEmail, isValidUsername } = require('../utils/validation');

class UserModel {
    constructor() {
        this.users = [];
        this.failedAttempts = new Map();
        this.activeSessions = new Map();
        this.refreshTokens = new Map();
        this.resetTokens = new Map();
        
        // Создание тестовых пользователей при инициализации
        this.initTestUsers();
    }
    
    async initTestUsers() {
        // Админ
        await this.create({
            username: 'admin',
            email: 'admin@example.com',
            password: 'Admin@123456',
            role: 'admin'
        });
        
        // Модератор
        await this.create({
            username: 'moderator',
            email: 'moderator@example.com',
            password: 'Moder@123456',
            role: 'moderator'
        });
        
        // Обычный пользователь
        await this.create({
            username: 'user',
            email: 'user@example.com',
            password: 'User@123456',
            role: 'user'
        });
        
        console.log('   Тестовые пользователи созданы:');
        console.log('   admin / Admin@123456');
        console.log('   moderator / Moder@123456');
        console.log('   user / User@123456');
    }
    
    async create(userData) {
        try {
            if (!isValidUsername(userData.username)) {
                throw new Error('Некорректное имя пользователя');
            }
            
            if (!isValidEmail(userData.email)) {
                throw new Error('Некорректный email');
            }
            
            if (this.findByUsername(userData.username)) {
                throw new Error('Имя пользователя уже занято');
            }
            
            if (this.findByEmail(userData.email)) {
                throw new Error('Email уже зарегистрирован');
            }
            
            const salt = await bcrypt.genSalt(config.bcryptRounds);
            const passwordHash = await bcrypt.hash(userData.password, salt);
            
            const newUser = {
                id: this.users.length + 1,
                username: userData.username,
                email: userData.email,
                passwordHash,
                salt,
                role: userData.role || 'user',
                isActive: true,
                emailVerified: false,
                createdAt: new Date().toISOString(),
                lastLogin: null,
                lastPasswordChange: new Date().toISOString(),
                passwordHistory: [passwordHash],
                failedLoginCount: 0,
                accountLockedUntil: null
            };
            
            this.users.push(newUser);
            
            logger.info('Пользователь создан', { 
                userId: newUser.id, 
                username: newUser.username,
                role: newUser.role 
            });
            
            return { ...newUser, passwordHash: undefined, salt: undefined };
            
        } catch (error) {
            logger.error('Ошибка при создании пользователя', { error: error.message });
            throw error;
        }
    }
    
    findByUsername(username) {
        return this.users.find(u => u.username === username);
    }
    
    findByEmail(email) {
        return this.users.find(u => u.email === email);
    }
    
    findById(id) {
        return this.users.find(u => u.id === id);
    }
    
    async validatePassword(user, password) {
        try {
            return await bcrypt.compare(password, user.passwordHash);
        } catch (error) {
            logger.error('Ошибка при проверке пароля', { userId: user.id });
            return false;
        }
    }
    
    addFailedAttempt(userId, ip) {
        const now = Date.now();
        const windowMs = config.loginAttemptsWindow * 60 * 1000;
        
        const attempts = this.failedAttempts.get(userId) || [];
        const recentAttempts = attempts.filter(a => now - a.timestamp < windowMs);
        recentAttempts.push({ timestamp: now, ip });
        
        this.failedAttempts.set(userId, recentAttempts);
        
        if (recentAttempts.length >= config.maxLoginAttempts) {
            const user = this.findById(userId);
            if (user) {
                user.accountLockedUntil = new Date(now + windowMs).toISOString();
                logger.security('ACCOUNT_LOCKED', userId, null, {
                    attempts: recentAttempts.length,
                    lockUntil: user.accountLockedUntil
                });
            }
        }
        
        return recentAttempts.length;
    }
    
    canAttemptLogin(userId) {
        const user = this.findById(userId);
        if (!user) return { allowed: false, reason: 'USER_NOT_FOUND' };
        
        if (!user.isActive) {
            return { allowed: false, reason: 'ACCOUNT_INACTIVE' };
        }
        
        if (user.accountLockedUntil) {
            if (new Date() < new Date(user.accountLockedUntil)) {
                return { 
                    allowed: false, 
                    reason: 'ACCOUNT_LOCKED',
                    lockedUntil: user.accountLockedUntil 
                };
            } else {
                user.accountLockedUntil = null;
            }
        }
        
        const attempts = this.failedAttempts.get(userId) || [];
        const recentAttempts = attempts.filter(a => 
            Date.now() - a.timestamp < config.loginAttemptsWindow * 60 * 1000
        );
        
        if (recentAttempts.length >= config.maxLoginAttempts) {
            return { 
                allowed: false, 
                reason: 'TOO_MANY_ATTEMPTS',
                attempts: recentAttempts.length,
                maxAttempts: config.maxLoginAttempts
            };
        }
        
        return { allowed: true };
    }
    
    resetFailedAttempts(userId) {
        this.failedAttempts.delete(userId);
        const user = this.findById(userId);
        if (user) {
            user.accountLockedUntil = null;
        }
    }
    
    addActiveSession(userId, token) {
        if (!this.activeSessions.has(userId)) {
            this.activeSessions.set(userId, new Set());
        }
        this.activeSessions.get(userId).add(token);
    }
    
    removeActiveSession(userId, token) {
        if (this.activeSessions.has(userId)) {
            this.activeSessions.get(userId).delete(token);
        }
    }
    
    getActiveSessionsCount(userId) {
        return this.activeSessions.get(userId)?.size || 0;
    }
    
    hasActiveSessions(userId) {
        return this.getActiveSessionsCount(userId) > 0;
    }
    
    terminateAllSessions(userId) {
        this.activeSessions.delete(userId);
        
        for (const [token, data] of this.refreshTokens.entries()) {
            if (data.userId === userId) {
                this.refreshTokens.delete(token);
            }
        }
        
        logger.security('ALL_SESSIONS_TERMINATED', userId);
    }
    
    createRefreshToken(userId) {
        const refreshToken = crypto.randomBytes(40).toString('hex');
        const expiresAt = new Date();
        expiresAt.setDate(expiresAt.getDate() + 7);
        
        this.refreshTokens.set(refreshToken, {
            userId,
            expiresAt,
            createdAt: new Date()
        });
        
        return refreshToken;
    }
    
    validateRefreshToken(token) {
        const data = this.refreshTokens.get(token);
        
        if (!data) return null;
        if (new Date() > data.expiresAt) {
            this.refreshTokens.delete(token);
            return null;
        }
        
        return data.userId;
    }
    
    invalidateRefreshToken(token) {
        this.refreshTokens.delete(token);
    }
    
    createResetToken(email, userId) {
        const resetToken = crypto.randomBytes(32).toString('hex');
        const expiresAt = new Date();
        expiresAt.setMinutes(expiresAt.getMinutes() + 30);
        
        this.resetTokens.set(email, {
            token: resetToken,
            userId,
            expiresAt
        });
        
        return resetToken;
    }
    
    validateResetToken(email, token) {
        const data = this.resetTokens.get(email);
        
        if (!data) return null;
        if (data.token !== token) return null;
        if (new Date() > data.expiresAt) {
            this.resetTokens.delete(email);
            return null;
        }
        
        return data.userId;
    }
    
    async changePassword(userId, newPassword) {
        const user = this.findById(userId);
        if (!user) throw new Error('Пользователь не найден');
        
        for (const oldHash of user.passwordHistory.slice(-3)) {
            const isSame = await bcrypt.compare(newPassword, oldHash);
            if (isSame) {
                throw new Error('Пароль уже использовался ранее');
            }
        }
        
        const salt = await bcrypt.genSalt(config.bcryptRounds);
        const passwordHash = await bcrypt.hash(newPassword, salt);
        
        user.passwordHash = passwordHash;
        user.salt = salt;
        user.passwordHistory.push(passwordHash);
        user.lastPasswordChange = new Date().toISOString();
        
        this.terminateAllSessions(userId);
        
        logger.security('PASSWORD_CHANGED', userId);
        
        return true;
    }
    
    getUsers(page = 1, limit = 10) {
        const start = (page - 1) * limit;
        const end = start + limit;
        
        return this.users.slice(start, end).map(u => ({
            id: u.id,
            username: u.username,
            email: u.email,
            role: u.role,
            isActive: u.isActive,
            createdAt: u.createdAt,
            lastLogin: u.lastLogin
        }));
    }
    
    updateUser(userId, updates) {
        const user = this.findById(userId);
        if (!user) throw new Error('Пользователь не найден');
        
        const allowedUpdates = ['role', 'isActive', 'emailVerified'];
        
        for (const field of allowedUpdates) {
            if (updates[field] !== undefined) {
                user[field] = updates[field];
            }
        }
        
        logger.info('Пользователь обновлен', { 
            userId, 
            updates: Object.keys(updates) 
        });
        
        return this.sanitizeUser(user);
    }
    
    sanitizeUser(user) {
        if (!user) return null;
        
        const sanitized = { ...user };
        delete sanitized.passwordHash;
        delete sanitized.salt;
        delete sanitized.passwordHistory;
        
        return sanitized;
    }
}

module.exports = new UserModel();