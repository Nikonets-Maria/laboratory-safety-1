const fs = require('fs');
const path = require('path');
const config = require('../config');

class Logger {
    constructor() {
        this.logDir = config.logDir;
        this.logLevel = config.logLevel;
        this.levels = {
            error: 0,
            warn: 1,
            info: 2,
            debug: 3
        };
    }
    
    formatMessage(level, message, meta = {}) {
        const timestamp = new Date().toISOString();
        const logEntry = {
            timestamp,
            level,
            message,
            ...meta,
            pid: process.pid,
            env: config.env
        };
        
        if (meta.password) delete meta.password;
        if (meta.token) delete meta.token;
        if (meta.authorization) delete meta.authorization;
        
        return JSON.stringify(logEntry);
    }
    
    log(level, message, meta = {}) {
        // Проверка уровня логирования
        if (this.levels[level] > this.levels[this.logLevel]) {
            return;
        }
        
        const formattedMessage = this.formatMessage(level, message, meta);
        
        // Запись в консоль
        const consoleMessage = `[${level.toUpperCase()}] ${new Date().toISOString()}: ${message}`;
        switch (level) {
            case 'error':
                console.error(consoleMessage);
                break;
            case 'warn':
                console.warn(consoleMessage);
                break;
            default:
                console.log(consoleMessage);
        }
        
        // Запись в файл
        const date = new Date().toISOString().split('T')[0];
        const logFile = path.join(this.logDir, `app-${date}.log`);
        
        fs.appendFileSync(logFile, formattedMessage + '\n', { flag: 'a' });
    }
    
    error(message, meta = {}) {
        this.log('error', message, meta);
    }
    
    warn(message, meta = {}) {
        this.log('warn', message, meta);
    }
    
    info(message, meta = {}) {
        this.log('info', message, meta);
    }
    
    debug(message, meta = {}) {
        this.log('debug', message, meta);
    }
    
    security(event, userId, req, meta = {}) {
        this.info(`[SECURITY] ${event}`, {
            userId,
            ip: req?.ip || req?.connection?.remoteAddress,
            userAgent: req?.get('user-agent'),
            path: req?.path,
            method: req?.method,
            ...meta
        });
    }
}

module.exports = new Logger();