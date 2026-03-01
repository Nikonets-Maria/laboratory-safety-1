function isValidEmail(email) {
    if (typeof email !== 'string') return false;
    if (email.length > 254) return false;
    
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
}

function isValidPassword(password) {
    if (typeof password !== 'string') return false;
    if (password.length < 8 || password.length > 72) return false;
    
    const hasUpperCase = /[A-Z]/.test(password);
    const hasLowerCase = /[a-z]/.test(password);
    const hasNumbers = /\d/.test(password);
    const hasSpecial = /[!@#$%^&*(),.?":{}|<>]/.test(password);
    
    return hasUpperCase && hasLowerCase && hasNumbers && hasSpecial;
}

function isValidUsername(username) {
    if (typeof username !== 'string') return false;
    if (username.length < 3 || username.length > 30) return false;
    
    return /^[a-zA-Z0-9_.]+$/.test(username);
}

function escapeHtml(unsafe) {
    if (!unsafe) return unsafe;
    return unsafe
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;")
        .replace(/\//g, "&#x2F;");
}

function sanitizeUser(user) {
    if (!user) return null;
    
    const sanitized = { ...user };
    
    delete sanitized.passwordHash;
    delete sanitized.salt;
    delete sanitized.passwordHistory;
    delete sanitized.resetToken;
    delete sanitized.refreshTokens;
    
    if (sanitized.username) sanitized.username = escapeHtml(sanitized.username);
    if (sanitized.email) sanitized.email = escapeHtml(sanitized.email);
    
    return sanitized;
}

module.exports = {
    isValidEmail,
    isValidPassword,
    isValidUsername,
    escapeHtml,
    sanitizeUser
};