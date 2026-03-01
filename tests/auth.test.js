const request = require('supertest');
const app = require('../src/app');

describe('Аутентификация', () => {
    describe('POST /api/auth/register', () => {
        it('должен успешно регистрировать нового пользователя', async () => {
            const res = await request(app)
                .post('/api/auth/register')
                .send({
                    username: 'testuser',
                    email: 'test@example.com',
                    password: 'Test@123456',
                    confirmPassword: 'Test@123456'
                });
            
            expect(res.statusCode).toBe(201);
            expect(res.body.success).toBe(true);
            expect(res.body.user).toHaveProperty('username', 'testuser');
            expect(res.body.tokens).toHaveProperty('accessToken');
        });
        
        it('должен возвращать ошибку при несовпадении паролей', async () => {
            const res = await request(app)
                .post('/api/auth/register')
                .send({
                    username: 'testuser2',
                    email: 'test2@example.com',
                    password: 'Test@123456',
                    confirmPassword: 'Different@123456'
                });
            
            expect(res.statusCode).toBe(400);
            expect(res.body.error).toBe('Пароли не совпадают');
        });
        
        it('должен возвращать ошибку при слабом пароле', async () => {
            const res = await request(app)
                .post('/api/auth/register')
                .send({
                    username: 'testuser3',
                    email: 'test3@example.com',
                    password: 'weak',
                    confirmPassword: 'weak'
                });
            
            expect(res.statusCode).toBe(400);
            expect(res.body.error).toContain('Некорректный пароль');
        });
    });
    
    describe('POST /api/auth/login', () => {
        it('должен успешно входить с правильными данными', async () => {
            const res = await request(app)
                .post('/api/auth/login')
                .send({
                    username: 'admin',
                    password: 'Admin@123456'
                });
            
            expect(res.statusCode).toBe(200);
            expect(res.body.success).toBe(true);
            expect(res.body.tokens).toHaveProperty('accessToken');
            expect(res.body.tokens).toHaveProperty('refreshToken');
        });
        
        it('должен возвращать ошибку при неверном пароле', async () => {
            const res = await request(app)
                .post('/api/auth/login')
                .send({
                    username: 'admin',
                    password: 'Wrong@123456'
                });
            
            expect(res.statusCode).toBe(401);
            expect(res.body.error).toBe('Неверные учетные данные');
        });
    });
});