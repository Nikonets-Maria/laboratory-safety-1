const dotenv = require('dotenv');
const path = require('path');
const fs = require('fs');

dotenv.config();

const logDir = process.env.LOG_DIR || path.join(__dirname, '../../logs');
if (!fs.existsSync(logDir)) {
    fs.mkdirSync(logDir, { recursive: true });
}

module.exports = {
    // Сервер
    port: process.env.PORT || 3000,
    env: process.env.NODE_ENV || 'development',
    
    // JWT
    jwtSecret: process.env.JWT_SECRET,
    jwtRefreshSecret: process.env.JWT_REFRESH_SECRET,
    jwtAccessExpiry: process.env.JWT_ACCESS_EXPIRY || '15m',
    jwtRefreshExpiry: process.env.JWT_REFRESH_EXPIRY || '7d',
    
    // Безопасность
    bcryptRounds: parseInt(process.env.BCRYPT_ROUNDS) || 12,
    maxLoginAttempts: parseInt(process.env.MAX_LOGIN_ATTEMPTS) || 5,
    loginAttemptsWindow: parseInt(process.env.LOGIN_ATTEMPTS_WINDOW) || 15, 
    
    // Rate limiting
    rateLimitWindowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 60000,
    rateLimitMaxRequests: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS) || 100,
    
    // Логирование
    logLevel: process.env.LOG_LEVEL || 'info',
    logDir: logDir,
    
    // Проверка наличия обязательных переменных
    validateConfig() {
        const required = ['jwtSecret', 'jwtRefreshSecret'];
        const missing = required.filter(key => !this[key]);
        
        if (missing.length > 0) {
            throw new Error(`Отсутствуют обязательные переменные окружения: ${missing.join(', ')}`);
        }
        
        return true;
    }
};