const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');

const config = require('./config');
const logger = require('./utils/logger');
const routes = require('./routes');
const { globalLimiter } = require('./middleware/rateLimit');

try {
    config.validateConfig();
} catch (error) {
    console.error(' Ошибка конфигурации:', error.message);
    process.exit(1);
}

const app = express();

app.set('trust proxy', 1);

app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:", "https:"],
        },
    },
}));

app.use(cors({
    origin: process.env.NODE_ENV === 'production' 
        ? ['https://yourdomain.com'] 
        : ['http://localhost:3000', 'http://localhost:3001'],
    credentials: true,
    optionsSuccessStatus: 200
}));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

app.use(globalLimiter);

app.use((req, res, next) => {
    logger.debug(`${req.method} ${req.url}`, {
        ip: req.ip,
        userAgent: req.get('user-agent')
    });
    next();
});

// Маршруты
app.use('/api', routes);

// 404
app.use((req, res) => {
    logger.warn('404 - Маршрут не найден', {
        url: req.url,
        method: req.method,
        ip: req.ip
    });
    
    res.status(404).json({
        success: false,
        error: 'Маршрут не найден',
        message: `Не найден маршрут: ${req.method} ${req.url}`
    });
});

// Глобальный обработчик ошибок
app.use((err, req, res, next) => {
    logger.error('Необработанная ошибка', {
        error: err.message,
        stack: err.stack,
        url: req.url,
        method: req.method,
        ip: req.ip
    });
    
    res.status(500).json({
        success: false,
        error: 'Внутренняя ошибка сервера',
        message: process.env.NODE_ENV === 'development' ? err.message : 'Что-то пошло не так'
    });
});

// Запуск сервера
if (require.main === module) {
    app.listen(config.port, () => {
        console.log('\n' + '='.repeat(60));
        console.log(' БЕЗОПАСНЫЙ МИКРОСЕРВИС АУТЕНТИФИКАЦИИ');
        console.log('='.repeat(60));
        console.log(` Сервер запущен: http://localhost:${config.port}`);
        console.log(` Статус: http://localhost:${config.port}/api/status`);
        console.log(` Режим: ${config.env}`);
        console.log('\n ДОСТУПНЫЕ МАРШРУТЫ:');
        console.log('\n Публичные:');
        console.log(`   POST  /api/auth/register     - Регистрация`);
        console.log(`   POST  /api/auth/login        - Вход`);
        console.log(`   POST  /api/auth/refresh      - Обновление токенов`);
        console.log(`   POST  /api/password/forgot   - Забыли пароль`);
        console.log(`   POST  /api/password/reset    - Сброс пароля`);
        console.log(`   GET   /api/status            - Информация о системе`);
        
        console.log('\n Аутентифицированные:');
        console.log(`   GET   /api/users/profile     - Профиль пользователя`);
        console.log(`   POST  /api/auth/logout       - Выход из системы`);
        console.log(`   POST  /api/auth/logout-all   - Выход из всех устройств`);
        console.log(`   POST  /api/password/change   - Смена пароля`);
        
        console.log('\n Администратор (требуется роль admin):');
        console.log(`   GET   /api/users             - Список пользователей`);
        console.log(`   GET   /api/users/:userId     - Пользователь по ID`);
        console.log(`   PATCH /api/users/:userId     - Обновление пользователя`);
        console.log(`   DELETE /api/users/:userId    - Деактивация пользователя`);
        
        console.log('\n ТЕСТОВЫЕ ПОЛЬЗОВАТЕЛИ:');
        console.log('   admin    / Admin@123456    (роль: admin)');
        console.log('   moderator / Moder@123456   (роль: moderator)');
        console.log('   user     / User@123456     (роль: user)');
        
        console.log('\n НАСТРОЙКИ БЕЗОПАСНОСТИ:');
        console.log(`   ✓ Bcrypt хеширование (${config.bcryptRounds} раундов)`);
        console.log(`   ✓ JWT токены (${config.jwtAccessExpiry} жизни)`);
        console.log(`   ✓ Refresh токены (${config.jwtRefreshExpiry})`);
        console.log(`   ✓ Rate limiting (${config.rateLimitMaxRequests} запросов/${config.rateLimitWindowMs/60000} мин)`);
        console.log(`   ✓ Блокировка после ${config.maxLoginAttempts} неудачных попыток`);
        console.log(`   ✓ Запрет повторного использования 3 последних паролей`);
        console.log(`   ✓ Валидация сложности паролей`);
        console.log(`   ✓ Экранирование вывода (XSS защита)`);
        console.log(`   ✓ Полное логирование всех событий`);
        
        console.log('='.repeat(60) + '\n');
    });
}

module.exports = app;