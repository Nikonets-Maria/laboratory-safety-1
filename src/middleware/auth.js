const jwt = require('jsonwebtoken');
const config = require('../config');
const logger = require('../utils/logger');
const User = require('../models/User');

function authenticate(req, res, next) {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        logger.security('MISSING_TOKEN', null, req);
        
        return res.status(401).json({
            success: false,
            error: 'Требуется аутентификация',
            message: 'Предоставьте JWT токен в формате Bearer <token>'
        });
    }
    
    const token = authHeader.split(' ')[1];
    
    try {
        const decoded = jwt.verify(token, config.jwtSecret);
        
        const user = User.findById(decoded.userId);
        if (!user) {
            logger.security('USER_NOT_FOUND', decoded.userId, req);
            
            return res.status(401).json({
                success: false,
                error: 'Пользователь не найден'
            });
        }
        
        if (!user.isActive) {
            logger.security('INACTIVE_ACCOUNT', decoded.userId, req);
            
            return res.status(403).json({
                success: false,
                error: 'Аккаунт деактивирован'
            });
        }
        
        req.user = {
            userId: decoded.userId,
            username: decoded.username,
            role: decoded.role,
            email: decoded.email
        };
        
        next();
        
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            logger.security('TOKEN_EXPIRED', null, req);
            
            return res.status(401).json({
                success: false,
                error: 'Токен истек',
                message: 'Обновите токен или выполните вход заново'
            });
        }
        
        if (error.name === 'JsonWebTokenError') {
            logger.security('INVALID_TOKEN', null, req, { error: error.message });
            
            return res.status(401).json({
                success: false,
                error: 'Недействительный токен'
            });
        }
        
        logger.error('Ошибка аутентификации', { error: error.message });
        
        res.status(500).json({
            success: false,
            error: 'Внутренняя ошибка сервера'
        });
    }
}

function authorize(...allowedRoles) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                success: false,
                error: 'Требуется аутентификация'
            });
        }
        
        if (!allowedRoles.includes(req.user.role)) {
            logger.security('UNAUTHORIZED_ACCESS', req.user.userId, req, {
                userRole: req.user.role,
                requiredRoles: allowedRoles,
                path: req.path
            });
            
            return res.status(403).json({
                success: false,
                error: 'Доступ запрещен',
                message: 'У вас недостаточно прав для выполнения этого действия'
            });
        }
        
        next();
    };
}

function checkResourceOwner(getResourceUserId) {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                success: false,
                error: 'Требуется аутентификация'
            });
        }
        
        const resourceUserId = getResourceUserId(req);
        
        if (req.user.userId !== resourceUserId && req.user.role !== 'admin') {
            logger.security('RESOURCE_ACCESS_DENIED', req.user.userId, req, {
                resourceUserId,
                path: req.path
            });
            
            return res.status(403).json({
                success: false,
                error: 'Доступ запрещен',
                message: 'У вас нет прав на этот ресурс'
            });
        }
        
        next();
    };
}

module.exports = {
    authenticate,
    authorize,
    checkResourceOwner
};