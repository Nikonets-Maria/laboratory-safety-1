const rateLimit = require('express-rate-limit');
const config = require('../config');
const logger = require('../utils/logger');

// Вспомогательная функция для безопасного получения IP
const getIp = (req) => {
    return req.ip || 
           req.connection?.remoteAddress || 
           req.socket?.remoteAddress || 
           'unknown';
};

// Базовый лимитер для всех запросов
const globalLimiter = rateLimit({
    windowMs: config.rateLimitWindowMs,
    max: config.rateLimitMaxRequests,
    message: {
        success: false,
        error: 'Слишком много запросов',
        message: 'Пожалуйста, повторите попытку позже'
    },
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => {
        return getIp(req);
    },
    handler: (req, res) => {
        logger.warn('Rate limit exceeded', {
            ip: getIp(req),
            path: req.path,
            method: req.method
        });
        
        res.status(429).json({
            success: false,
            error: 'Слишком много запросов',
            message: 'Пожалуйста, повторите попытку позже',
            retryAfter: Math.ceil(config.rateLimitWindowMs / 1000)
        });
    },
    validate: false
});

// Строгий лимитер для попыток входа
const loginLimiter = rateLimit({
    windowMs: 60 * 1000, 
    max: 3,
    skipSuccessfulRequests: true,
    keyGenerator: (req) => {
        const username = req.body?.username || 'anonymous';
        return `${getIp(req)}-${username}`;
    },
    handler: (req, res) => {
        logger.security('LOGIN_RATE_LIMIT', null, req, {
            username: req.body?.username
        });
        
        res.status(429).json({
            success: false,
            error: 'Слишком много попыток входа',
            message: 'Пожалуйста, подождите 1 минуту перед следующей попыткой'
        });
    },
    validate: false
});

// Лимитер для регистрации
const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, 
    max: 5,
    message: {
        success: false,
        error: 'Слишком много регистраций',
        message: 'С одного IP адреса можно зарегистрировать не более 5 аккаунтов в час'
    },
    keyGenerator: (req) => getIp(req),
    validate: false
});

// Лимитер для сброса пароля
const passwordResetLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 3,
    message: {
        success: false,
        error: 'Слишком много запросов на сброс пароля',
        message: 'Повторите попытку через час'
    },
    keyGenerator: (req) => getIp(req),
    validate: false
});

module.exports = {
    globalLimiter,
    loginLimiter,
    registerLimiter,
    passwordResetLimiter
};