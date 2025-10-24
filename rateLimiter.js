// Store login attempts with timestamps
const loginAttempts = new Map();

// Rate limit: 1 attempt per 5 seconds per email
function rateLimitLogin(req, res, next) {
  const { email } = req.body;

  if (!email) {
    return next();
  }

  const now = Date.now();
  const lastAttempt = loginAttempts.get(email);

  if (lastAttempt && now - lastAttempt < 5000) {
    const waitTime = Math.ceil((5000 - (now - lastAttempt)) / 1000);
    return res.status(429).json({
      error: `Too many login attempts. Please wait ${waitTime} seconds.`,
    });
  }

  loginAttempts.set(email, now);
  next();
}

module.exports = { rateLimitLogin };
