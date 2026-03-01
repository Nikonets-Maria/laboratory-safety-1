const express = require('express');
const router = express.Router();

const authRoutes = require('./auth');
const userRoutes = require('./users');
const passwordRoutes = require('./password');

router.use('/auth', authRoutes);
router.use('/users', userRoutes);
router.use('/password', passwordRoutes);

router.get('/status', (req, res) => {
    res.json({
        service: 'Secure Authentication Microservice',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        endpoints: {
            auth: ['POST /auth/register', 'POST /auth/login', 'POST /auth/refresh', 'POST /auth/logout', 'POST /auth/logout-all'],
            users: ['GET /users/profile', 'GET /users (admin)', 'GET /users/:userId (admin)', 'PATCH /users/:userId (admin)', 'DELETE /users/:userId (admin)'],
            password: ['POST /password/forgot', 'POST /password/reset', 'POST /password/change']
        }
    });
});

module.exports = router;