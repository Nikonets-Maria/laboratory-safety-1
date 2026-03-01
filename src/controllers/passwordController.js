const User = require('../models/User');
const logger = require('../utils/logger');
const { isValidEmail, isValidPassword } = require('../utils/validation');

class PasswordController {
    async forgotPassword(req, res) {
        try {
            const { email } = req.body;
            
            if (!email || !isValidEmail(email)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректный email'
                });
            }
            
            const user = User.findByEmail(email);
            
            if (!user) {
                logger.security('PASSWORD_RESET_REQUEST', null, req, { 
                    email,
                    reason: 'USER_NOT_FOUND'
                });
                
                return res.json({
                    success: true,
                    message: 'Если пользователь с таким email существует, инструкции отправлены'
                });
            }
            
            if (!user.isActive) {
                logger.security('PASSWORD_RESET_INACTIVE', user.id, req);
                
                return res.json({
                    success: true,
                    message: 'Если пользователь с таким email существует, инструкции отправлены'
                });
            }
            
            const resetToken = User.createResetToken(email, user.id);
            
            console.log('\n ДЕМО: Ссылка для сброса пароля');
            console.log(`http://localhost:3000/reset-password?token=${resetToken}&email=${encodeURIComponent(email)}\n`);
            
            logger.security('PASSWORD_RESET_TOKEN_CREATED', user.id, req, {
                email
            });
            
            res.json({
                success: true,
                message: 'Если пользователь с таким email существует, инструкции отправлены'
            });
            
        } catch (error) {
            logger.error('Ошибка при запросе сброса пароля', { error: error.message });
            
            res.status(500).json({
                success: false,
                error: 'Внутренняя ошибка сервера'
            });
        }
    }
    
    async resetPassword(req, res) {
        try {
            const { email, token, newPassword, confirmPassword } = req.body;
            
            if (!email || !token || !newPassword || !confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Все поля обязательны'
                });
            }
            
            if (newPassword !== confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Пароли не совпадают'
                });
            }
            
            if (!isValidPassword(newPassword)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректный пароль',
                    message: 'Пароль должен содержать минимум 8 символов, включая заглавные, строчные буквы, цифры и спецсимволы'
                });
            }
            
            const userId = User.validateResetToken(email, token);
            
            if (!userId) {
                logger.security('PASSWORD_RESET_INVALID_TOKEN', null, req, { email });
                
                return res.status(400).json({
                    success: false,
                    error: 'Недействительная или истекшая ссылка'
                });
            }
            
            await User.changePassword(userId, newPassword);
            
            logger.security('PASSWORD_RESET_SUCCESS', userId, req, { email });
            
            res.json({
                success: true,
                message: 'Пароль успешно изменен. Выполните вход с новым паролем.'
            });
            
        } catch (error) {
            logger.error('Ошибка при сбросе пароля', { error: error.message });
            
            if (error.message === 'Пароль уже использовался ранее') {
                return res.status(400).json({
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
    
    async changePassword(req, res) {
        try {
            const { currentPassword, newPassword, confirmPassword } = req.body;
            
            if (!currentPassword || !newPassword || !confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Все поля обязательны'
                });
            }
            
            if (newPassword !== confirmPassword) {
                return res.status(400).json({
                    success: false,
                    error: 'Пароли не совпадают'
                });
            }
            
            if (!isValidPassword(newPassword)) {
                return res.status(400).json({
                    success: false,
                    error: 'Некорректный пароль',
                    message: 'Пароль должен содержать минимум 8 символов, включая заглавные, строчные буквы, цифры и спецсимволы'
                });
            }
            
            const user = User.findById(req.user.userId);
            
            const isValid = await User.validatePassword(user, currentPassword);
            
            if (!isValid) {
                logger.security('PASSWORD_CHANGE_FAILED', req.user.userId, req, {
                    reason: 'INVALID_CURRENT_PASSWORD'
                });
                
                return res.status(401).json({
                    success: false,
                    error: 'Неверный текущий пароль'
                });
            }
            
            await User.changePassword(req.user.userId, newPassword);
            
            logger.security('PASSWORD_CHANGED', req.user.userId, req);
            
            res.json({
                success: true,
                message: 'Пароль успешно изменен'
            });
            
        } catch (error) {
            logger.error('Ошибка при смене пароля', { error: error.message });
            
            if (error.message === 'Пароль уже использовался ранее') {
                return res.status(400).json({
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
}

module.exports = new PasswordController();