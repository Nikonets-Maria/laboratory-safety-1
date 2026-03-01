const request = require('supertest');
const app = require('../src/app');

describe('Авторизация', () => {
    let adminToken, userToken;
    
    beforeAll(async () => {
        const adminRes = await request(app)
            .post('/api/auth/login')
            .send({
                username: 'admin',
                password: 'Admin@123456'
            });
        
        adminToken = adminRes.body.tokens.accessToken;
        
        const userRes = await request(app)
            .post('/api/auth/login')
            .send({
                username: 'user',
                password: 'User@123456'
            });
        
        userToken = userRes.body.tokens.accessToken;
    });
    
    describe('GET /api/users/profile', () => {
        it('должен возвращать профиль для аутентифицированного пользователя', async () => {
            const res = await request(app)
                .get('/api/users/profile')
                .set('Authorization', `Bearer ${userToken}`);
            
            expect(res.statusCode).toBe(200);
            expect(res.body.user).toHaveProperty('username', 'user');
        });
        
        it('должен возвращать 401 без токена', async () => {
            const res = await request(app)
                .get('/api/users/profile');
            
            expect(res.statusCode).toBe(401);
        });
    });
    
    describe('GET /api/users (админский доступ)', () => {
        it('должен разрешать доступ администратору', async () => {
            const res = await request(app)
                .get('/api/users')
                .set('Authorization', `Bearer ${adminToken}`);
            
            expect(res.statusCode).toBe(200);
            expect(res.body).toHaveProperty('users');
        });
        
        it('должен запрещать доступ обычному пользователю', async () => {
            const res = await request(app)
                .get('/api/users')
                .set('Authorization', `Bearer ${userToken}`);
            
            expect(res.statusCode).toBe(403);
            expect(res.body.error).toBe('Доступ запрещен');
        });
    });
});